/*
 * Read-only shared file mapping for the DMIP index.
 *
 * mmapFile(path: string): ArrayBuffer
 *   Maps the whole file PROT_READ / MAP_SHARED and exposes it as an external
 *   ArrayBuffer. The pages live once in the kernel page cache and are shared
 *   with every other process mapping the same file. The mapping is released
 *   with munmap(2) when the ArrayBuffer is garbage collected, so an index that
 *   was replaced through rename(2) stays valid for as long as it is referenced.
 *   The buffer is read-only memory: writing to it terminates the process.
 */
#define _GNU_SOURCE
#define NAPI_VERSION 8
#include <node_api.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static void unmap_finalizer(napi_env env, void* data, void* hint) {
  (void)env;
  munmap(data, (size_t)(uintptr_t)hint);
}

static napi_value fail(napi_env env, const char* what, int err) {
  char message[512];
  if (err != 0) snprintf(message, sizeof(message), "%s: %s", what, strerror(err));
  else snprintf(message, sizeof(message), "%s", what);
  napi_throw_error(env, NULL, message);
  return NULL;
}

static napi_value mmap_file(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  char path[4096];
  size_t path_len = 0;

  if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1 ||
      napi_get_value_string_utf8(env, argv[0], path, sizeof(path), &path_len) != napi_ok) {
    napi_throw_type_error(env, NULL, "mmapFile(path) expects a string path");
    return NULL;
  }
  if (path_len >= sizeof(path) - 1) return fail(env, "mmapFile: path too long", 0);

  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return fail(env, "mmapFile: open failed", errno);

  struct stat st;
  if (fstat(fd, &st) != 0) {
    int err = errno;
    close(fd);
    return fail(env, "mmapFile: fstat failed", err);
  }
  if (!S_ISREG(st.st_mode) || st.st_size <= 0) {
    close(fd);
    return fail(env, "mmapFile: not a non-empty regular file", 0);
  }

  size_t size = (size_t)st.st_size;
  void* addr = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
  int err = errno;
  close(fd);
  if (addr == MAP_FAILED) return fail(env, "mmapFile: mmap failed", err);
  madvise(addr, size, MADV_RANDOM);

  napi_value buffer;
  if (napi_create_external_arraybuffer(env, addr, size, unmap_finalizer, (void*)(uintptr_t)size, &buffer) != napi_ok) {
    munmap(addr, size);
    return fail(env, "mmapFile: external ArrayBuffers are not available in this runtime", 0);
  }
  return buffer;
}

NAPI_MODULE_INIT() {
  napi_value fn;
  if (napi_create_function(env, "mmapFile", NAPI_AUTO_LENGTH, mmap_file, NULL, &fn) != napi_ok ||
      napi_set_named_property(env, exports, "mmapFile", fn) != napi_ok) {
    napi_throw_error(env, NULL, "mmap_ip: failed to register mmapFile");
    return NULL;
  }
  return exports;
}
