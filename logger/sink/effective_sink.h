#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>

#include "compress/compress.h"
#include "context/context.h"
#include "crypt/crypt.h"
#include "mmap/mmap_aux.h"
#include "sinks/sink.h"
#include "space.h"

namespace logger {

namespace detail {
struct ChunkHeader {
  static constexpr uint64_t kMagic = 0xdeadbeefdada1100;
  uint64_t magic;
  uint64_t size;
  char pub_key[128];

  ChunkHeader() : magic(kMagic), size(0) {}
};

struct ItemHeader {
  static constexpr uint32_t kMagic = 0xbe5fba11;
  uint32_t magic;
  uint32_t size;

  ItemHeader() : magic(kMagic), size(0) {}
};

}  // namespace detail

class EffectiveSink final : public LogSink {
 public:
  struct Conf {
    std::filesystem::path dir;         // 文件目录
    std::string prefix;                // 文件名前缀，文件名命名格式：{prefix}_{datetime}.log
    std::string pub_key;               // 公钥
    std::chrono::minutes interval{5};  // 淘汰间隔
    megabytes single_size{4};          // 单个文件大小
    megabytes total_size{100};         // 总共文件大小
    megabytes cache_size{16};          // 单块缓存容量上限（默认 16MB），写满且备缓存未空闲时阻塞生产者
    std::chrono::milliseconds max_cache_wait{50};  // 写满且备缓存忙时最多等待多久，超时则降级丢弃该条
    LogLevel degradation_level{LogLevel::kInfo};   // 降级时，低于该级别的日志被丢弃（减少落盘数据量）
  };

  explicit EffectiveSink(Conf conf);

  ~EffectiveSink() override = default;

  void Log(const LogMsg& msg) override;

  void SetFormatter(std::unique_ptr<Formatter> formatter) override;

  void Flush() override;

 private:
  void SwapCache_();

  bool NeedCacheToFile_();

  // 仅调用者已持有 mutex_（通过 lock）时可调用：等待 master 有空间容纳 size 字节。
  // master 满且 slave 空闲时执行交换；单条超过上限则放行，避免死锁。
  // 返回 true 表示可写入；返回 false 表示等待超时（触发降级丢弃），不应写入。
  bool WaitForSpace_(std::unique_lock<std::mutex>& lock, size_t size);

  // 仅调用者已持有 mutex_ 时可调用：交换 master/slave，并唤醒等待空间的写者。
  void SwapCacheLocked_();

  void WriteToCache_(const void* data, uint32_t size);

  void PrepareToFile_();

  void CacheToFile_();

  std::filesystem::path GetFilePath_();

  void ElimateFiles_();

 private:
  Conf conf_;
  std::mutex mutex_;
  std::condition_variable space_cv_;
  std::unique_ptr<Formatter> formatter_;
  ctx::TaskRunnerTag task_runner_;
  std::unique_ptr<crypt::Crypt> crypt_;
  std::unique_ptr<MMapAux> master_cache_;
  std::unique_ptr<MMapAux> slave_cache_;
  std::filesystem::path log_file_path_;
  std::string client_pub_key_;
  std::atomic<bool> is_slave_free_{true};
  size_t cache_capacity_{0};
  size_t degrade_count_{0};  // 累计降级丢弃条数（用于观测，可加日志/监控）
};

}  // namespace logger
