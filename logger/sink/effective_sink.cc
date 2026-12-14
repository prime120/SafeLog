#include "sinks/effective_sink.h"

#include <fstream>

#include "compress/zlib_compress.h"
#include "compress/zstd_compress.h"
#include "crypt/aes_crypt.h"
#include "defer.h"
#include "formatter/effective_formatter.h"
#include "internal_log.h"
#include "utils/file_util.h"
#include "utils/sys_util.h"
#include "utils/timer_count.h"

namespace logger {

EffectiveSink::EffectiveSink(Conf conf) : conf_(std::move(conf)) {
  LOG_INFO("EffectiveSink: dir={}, prefix={}, pub_key={}, interval={}, single_size={}, total_size={}",
           conf_.dir.string(), conf_.prefix, conf_.pub_key, conf_.interval.count(), conf_.single_size.count(),
           conf_.total_size.count());
  cache_capacity_ = space_cast<bytes>(conf_.cache_size).count();
  if (cache_capacity_ < sizeof(detail::ChunkHeader)) {
    cache_capacity_ = sizeof(detail::ChunkHeader);
  }
  if (!std::filesystem::exists(conf_.dir)) {
    std::filesystem::create_directories(conf_.dir);
  }
  task_runner_ = NEW_TASK_RUNNER(10086);  // 10086 is file runner tag
  formatter_ = std::make_unique<EffectiveFormatter>();
  auto ecdh_key = crypt::GenECDHKey();
  auto client_pri = std::get<0>(ecdh_key);
  client_pub_key_ = std::get<1>(ecdh_key);
  LOG_INFO("EffectiveSink: client pub size {}", client_pub_key_.size());
  std::string svr_pub_key_bin = crypt::HexKeyToBinary(conf_.pub_key);
  std::string shared_secret = crypt::GenECDHSharedSecret(client_pri, svr_pub_key_bin);
  crypt_ = std::make_unique<crypt::AESCrypt>(shared_secret);
  master_cache_ = std::make_unique<MMapAux>(conf_.dir / "master_cache");
  slave_cache_ = std::make_unique<MMapAux>(conf_.dir / "slave_cache");
  if (!master_cache_ || !slave_cache_) {
    throw std::runtime_error("EffectiveSink::EffectiveSink: create mmap failed");
  }

  if (!slave_cache_->Empty()) {
    is_slave_free_.store(false);
    PrepareToFile_();
    WAIT_TASK_IDLE(task_runner_);
  }

  if (!master_cache_->Empty()) {
    if (is_slave_free_.load()) {
      SwapCache_();  // SwapCache_ 内部会锁 mutex 并把 is_slave_free_ 置为 false
    }
    PrepareToFile_();
  }

  POST_REPEATED_TASK(task_runner_, [this]() { ElimateFiles_(); }, conf_.interval, -1);
}

void EffectiveSink::Log(const LogMsg& msg) {
  static thread_local MemoryBuf buf;
  formatter_->Format(msg, &buf);

  // 压缩与加密是纯 CPU 操作，不依赖公共缓存，因此在锁外执行。
  // zstd 的压缩上下文是有状态的，用 thread_local 避免跨线程竞争同一个 cctx。
  static thread_local std::unique_ptr<compress::Compression> compress;
  if (!compress) {
    compress = std::make_unique<compress::ZstdCompress>();
  }
  {
    // master 是否为空需要与交换操作保持一致，放在锁内判断，避免与交换竞态。
    std::lock_guard<std::mutex> lock(mutex_);
    if (master_cache_->Empty()) {
      compress->ResetStream();
    }
  }

  MemoryBuf compressed_buf;
  compressed_buf.reserve(compress->CompressedBound(buf.size()));
  size_t compressed_size = compress->Compress(buf.data(), buf.size(), compressed_buf.data(), compressed_buf.capacity());
  if (compressed_size == 0) {
    LOG_ERROR("EffectiveSink::Log: compress failed");
    return;
  }

  MemoryBuf encryped_buf;
  encryped_buf.reserve(compressed_size + 16);
  crypt_->Encrypt(compressed_buf.data(), compressed_size, encryped_buf);
  if (encryped_buf.empty()) {
    LOG_ERROR("EffectiveSink::Log: encrypt failed");
    return;
  }

  // 只有写入公共缓存与主备交换需要互斥保护，压缩/加密已移出临界区。
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!WaitForSpace_(lock, encryped_buf.size())) {
      // 等待超时（生产长期快于落盘）：降级——低于 degradation_level 的日志直接丢弃，
      // 减少要落盘的数据量，让消费速度追平生产速度。落盘完成后自动退出降级。
      if (msg.level < conf_.degradation_level) {
        ++degrade_count_;
        return;
      }
      // 高优先级（>= degradation_level）日志不允许丢：退化为无界等待，确保最终落盘。
      while (master_cache_->Size() + encryped_buf.size() > cache_capacity_) {
        if (is_slave_free_.load()) {
          SwapCacheLocked_();
          PrepareToFile_();
        } else {
          space_cv_.wait(lock);
        }
      }
    }
    WriteToCache_(encryped_buf.data(), encryped_buf.size());
    if (NeedCacheToFile_()) {
      if (is_slave_free_.load()) {
        SwapCacheLocked_();
      }
      PrepareToFile_();
    }
  }
}

void EffectiveSink::SetFormatter(std::unique_ptr<Formatter> formatter) {}

void EffectiveSink::Flush() {
  TIMER_COUNT("Flush");
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!master_cache_->Empty() && is_slave_free_.load()) {
      SwapCacheLocked_();
    }
    PrepareToFile_();
  }
  WAIT_TASK_IDLE(task_runner_);

  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (!master_cache_->Empty() && is_slave_free_.load()) {
      SwapCacheLocked_();
    }
    PrepareToFile_();
  }
  WAIT_TASK_IDLE(task_runner_);
}

void EffectiveSink::SwapCache_() {
  std::lock_guard<std::mutex> lock(mutex_);
  SwapCacheLocked_();
}

// 仅调用者已持有 mutex_ 时调用。
void EffectiveSink::SwapCacheLocked_() {
  std::swap(master_cache_, slave_cache_);
  is_slave_free_.store(false);
  space_cv_.notify_all();  // 新的空 master 可能让阻塞的写者继续
}

bool EffectiveSink::NeedCacheToFile_() {
  return master_cache_->GetRatio() > 0.8;
}

// 仅调用者已持有 mutex_ 时调用：等待 master 有空间容纳 size 字节。
// master 写满且 slave 空闲时先交换出空 master；否则等待后台落盘释放 slave。
// 单条超过容量上限时退化为“master 为空即写入”，避免永久阻塞（会短暂超过上限）。
// 返回 true 表示可写入；返回 false 表示等待超过 max_cache_wait（调用方决定是否降级丢弃）。
bool EffectiveSink::WaitForSpace_(std::unique_lock<std::mutex>& lock, size_t size) {
  if (size > cache_capacity_) {
    while (!master_cache_->Empty()) {
      if (is_slave_free_.load()) {
        SwapCacheLocked_();
        PrepareToFile_();
      } else {
        if (space_cv_.wait_for(lock, conf_.max_cache_wait) == std::cv_status::timeout) {
          return false;
        }
      }
    }
    return true;
  }

  while (master_cache_->Size() + size > cache_capacity_) {
    if (is_slave_free_.load()) {
      SwapCacheLocked_();
      PrepareToFile_();
    } else {
      if (space_cv_.wait_for(lock, conf_.max_cache_wait) == std::cv_status::timeout) {
        return false;
      }
    }
  }
  return true;
}

void EffectiveSink::WriteToCache_(const void* data, uint32_t size) {
  detail::ItemHeader item_header;
  item_header.size = size;
  master_cache_->Push(&item_header, sizeof(item_header));
  master_cache_->Push(data, size);
}

void EffectiveSink::PrepareToFile_() {
  POST_TASK(task_runner_, [this]() { CacheToFile_(); });
}

void EffectiveSink::CacheToFile_() {
  TIMER_COUNT("CacheToFile_");
  if (is_slave_free_.load()) {
    return;
  }

  // slave 处于“忙碌”态期间，写线程不会交换它，因此可以安全地在锁外读取与落盘。
  if (slave_cache_->Empty()) {
    std::lock_guard<std::mutex> lock(mutex_);
    is_slave_free_.store(true);
    space_cv_.notify_all();
    return;
  }

  {
    auto file_path = GetFilePath_();
    detail::ChunkHeader chunk_header;
    chunk_header.size = slave_cache_->Size();
    memcpy(chunk_header.pub_key, client_pub_key_.data(), client_pub_key_.size());
    // write header and slave data to file use append mode
    std::ofstream ofs(file_path, std::ios::binary | std::ios::app);
    ofs.write(reinterpret_cast<char*>(&chunk_header), sizeof(chunk_header));
    ofs.write(reinterpret_cast<char*>(slave_cache_->Data()), chunk_header.size);
    ofs.close();
  }

  std::lock_guard<std::mutex> lock(mutex_);
  slave_cache_->Clear();
  is_slave_free_.store(true);
  space_cv_.notify_all();
}

std::filesystem::path EffectiveSink::GetFilePath_() {
  // file pattern：{prefix}_{datetime}.log or {prefix}_{datetime}_{index}.log
  auto GetDateTimePath = [this]() -> std::filesystem::path {
    std::time_t now = std::time(nullptr);
    std::tm tm;
    LocalTime(&tm, &now);
    char time_buf[32] = {0};
    std::strftime(time_buf, sizeof(time_buf), "%Y%m%d%H%M%S", &tm);
    return (conf_.dir / (conf_.prefix + "_" + time_buf));
  };

  if (log_file_path_.empty()) {
    log_file_path_ = GetDateTimePath().string() + ".log";
  } else {
    auto file_size = fs::GetFileSize(log_file_path_);
    bytes single_bytes = space_cast<bytes>(conf_.single_size);
    if (file_size > single_bytes.count()) {
      auto date_time_path = GetDateTimePath();
      auto file_path = date_time_path.string() + ".log";
      if (std::filesystem::exists(file_path)) {
        // find how many files have the same time in the directory, then index + 1
        int index = 0;
        for (auto& p : std::filesystem::directory_iterator(conf_.dir)) {
          if (p.path().filename().string().find(date_time_path.string()) != std::string::npos) {
            ++index;
          }
        }
        log_file_path_ = date_time_path.string() + "_" + std::to_string(index) + ".log";
      } else {
        log_file_path_ = file_path;
      }
    }
  }
  LOG_INFO("EffectiveSink::GetFilePath_: log_file_path={}", log_file_path_.string());
  return log_file_path_;
}

void EffectiveSink::ElimateFiles_() {
  LOG_INFO("EffectiveSink::ElimateFiles_: start");
  std::vector<std::filesystem::path> files;
  for (auto& p : std::filesystem::directory_iterator(conf_.dir)) {
    if (p.path().extension() == ".log") {
      files.push_back(p.path());
    }
  }

  std::sort(files.begin(), files.end(), [](const std::filesystem::path& lhs, const std::filesystem::path& rhs) {
    return std::filesystem::last_write_time(lhs) > std::filesystem::last_write_time(rhs);
  });

  size_t total_bytes = space_cast<bytes>(conf_.total_size).count();
  size_t used_bytes = 0;
  for (auto& file : files) {
    used_bytes += fs::GetFileSize(file);
    if (used_bytes > total_bytes) {
      LOG_INFO("EffectiveSink::ElimateFiles_: remove file={}", file.string());
      std::filesystem::remove(file);
    }
  }
}

}  // namespace logger
