// CUDA device backend for the N6 core (feature `cuda`).
//
// One thread per 128-byte block, scalar port of `cipher::portable`. The whole
// key schedule is one flat 8,592-byte blob uploaded to device memory once per
// batch (`schedule_blob` in `cuda_schedule.rs` defines the layout; the
// kernel reads it with the same offsets). S-boxes are generated on the device
// from the AES polynomial, exactly as the portable path derives them from
// `gf256_inv`, so no tables need uploading.
//
// `Backend::Cuda` is opt-in and never the default (`Backend::best` stays a CPU
// backend). If the module failed to build (no nvcc) or no device is present,
// `device_available()` reports false and `encrypt_blocks` / `decrypt_blocks`
// return false, so the caller falls back to the portable path.

#![allow(dead_code)]

use crate::cipher::{N6Key, BLOCK_LEN};
use std::ffi::c_void;
use std::sync::OnceLock;

const SCHEDULE_LEN: usize = crate::cuda_schedule::SCHEDULE_LEN; // 8,592

// The context is initialized once and only ever read afterwards; the CUDA
// runtime handles are safe to share between threads.
struct CtxPtr<T>(*mut T);
unsafe impl<T> Send for CtxPtr<T> {}
unsafe impl<T> Sync for CtxPtr<T> {}

#[repr(C)]
struct CudaCtx {
    module: CtxPtr<c_void>,
    encrypt_fn: CtxPtr<c_void>,
    decrypt_fn: CtxPtr<c_void>,
    schedule_ptr: CtxPtr<u8>,
    schedule_len: usize,
}

static CTX: OnceLock<Option<CudaCtx>> = OnceLock::new();

// FFI to the cudart + cuBLAS-free driver API subset used here. Linking is done
// by build.rs (nvcc -c then cc, or direct cudart static link on Linux).
#[link(name = "cudart")]
extern "C" {
    fn cudaGetDeviceCount(count: *mut i32) -> i32;
    fn cudaGetDeviceProperties(prop: *mut c_void, device: i32) -> i32;
    fn cuModuleLoad(module: *mut *mut c_void, path: *const u8) -> i32;
    fn cuModuleUnload(module: *mut c_void) -> i32;
    fn cuModuleGetFunction(function: *mut *mut c_void, module: *mut c_void, name: *const u8)
        -> i32;
    fn cudaMalloc(ptr: *mut *mut c_void, bytes: usize) -> i32;
    fn cudaFree(ptr: *mut c_void) -> i32;
    fn cudaMemcpy(dst: *mut c_void, src: *const c_void, bytes: usize, kind: i32) -> i32;
    fn cudaLaunchKernel(
        function: *mut c_void,
        grid_x: u32,
        grid_y: u32,
        grid_z: u32,
        block_x: u32,
        block_y: u32,
        block_z: u32,
        shared_mem_bytes: u32,
        stream: *mut c_void,
        params: *mut *mut c_void,
        extra: *mut *mut c_void,
    ) -> i32;
    fn cudaGetLastError() -> i32;
    fn cudaDeviceSynchronize() -> i32;
}

const CUDA_SUCCESS: i32 = 0;
const CUDA_MEMCPY_H2D: i32 = 1;
const CUDA_MEMCPY_D2H: i32 = 2;

fn load_ctx() -> Option<&'static CudaCtx> {
    CTX.get_or_init(|| {
        unsafe {
            let mut count: i32 = 0;
            if cudaGetDeviceCount(&mut count) != CUDA_SUCCESS || count < 1 {
                return None;
            }
            // The cubin is compiled for sm_120 (RTX 5090) by default; if the
            // build ran without nvcc it is an empty file and load fails here,
            // which is the "no GPU backend" case.
            let path = concat!(env!("OUT_DIR"), "/octavo_n6.cubin\0");
            let mut module: *mut c_void = std::ptr::null_mut();
            if cuModuleLoad(&mut module, path.as_ptr().cast::<u8>()) != CUDA_SUCCESS {
                return None;
            }
            let mut enc_fn: *mut c_void = std::ptr::null_mut();
            let mut dec_fn: *mut c_void = std::ptr::null_mut();
            if cuModuleGetFunction(&mut enc_fn, module, b"octavo_n6_encrypt\0".as_ptr())
                != CUDA_SUCCESS
                || cuModuleGetFunction(&mut dec_fn, module, b"octavo_n6_decrypt\0".as_ptr())
                    != CUDA_SUCCESS
            {
                cuModuleUnload(module);
                return None;
            }
            let mut schedule_ptr: *mut c_void = std::ptr::null_mut();
            if cudaMalloc(&mut schedule_ptr, SCHEDULE_LEN) != CUDA_SUCCESS {
                cuModuleUnload(module);
                return None;
            }
            Some(CudaCtx {
                module: CtxPtr(module),
                encrypt_fn: CtxPtr(enc_fn),
                decrypt_fn: CtxPtr(dec_fn),
                schedule_ptr: CtxPtr(schedule_ptr.cast::<u8>()),
                schedule_len: SCHEDULE_LEN,
            })
        }
    })
    .as_ref()
}

/// True when the `cuda` feature built a cubin and a device is present.
pub fn device_available() -> bool {
    load_ctx().is_some()
}

fn launch(
    ctx: &CudaCtx,
    function: *mut c_void,
    schedule: &[u8; SCHEDULE_LEN],
    blocks: &mut [[u8; BLOCK_LEN]],
    start_idx: u64,
) -> bool {
    if blocks.is_empty() {
        return true;
    }
    unsafe {
        if cudaMemcpy(
            ctx.schedule_ptr.0.cast::<c_void>(),
            schedule.as_ptr().cast::<c_void>(),
            SCHEDULE_LEN,
            CUDA_MEMCPY_H2D,
        ) != CUDA_SUCCESS
        {
            return false;
        }
        // Stage blocks on the host, copy in, launch, copy out. The kernel is
        // one thread per block; 256 threads per block is the standard cap.
        let n = blocks.len();
        let mut d_blocks: *mut c_void = std::ptr::null_mut();
        if cudaMalloc(&mut d_blocks, n * BLOCK_LEN) != CUDA_SUCCESS {
            return false;
        }
        let flat: Vec<u8> = blocks.iter().flat_map(|b| b.iter().copied()).collect();
        let mut ok = cudaMemcpy(
            d_blocks,
            flat.as_ptr().cast::<c_void>(),
            flat.len(),
            CUDA_MEMCPY_H2D,
        ) == CUDA_SUCCESS;
        if ok {
            let mut args: [*mut c_void; 3] = [
                std::mem::transmute(&d_blocks),
                std::mem::transmute(&ctx.schedule_ptr.0),
                std::mem::transmute(&start_idx),
            ];
            let blocks_per_kernel: u32 = 256;
            let grid = (n as u32).div_ceil(blocks_per_kernel);
            ok = cudaLaunchKernel(
                function,
                grid,
                1,
                1,
                blocks_per_kernel,
                1,
                1,
                0,
                std::ptr::null_mut(),
                args.as_mut_ptr(),
                std::ptr::null_mut(),
            ) == CUDA_SUCCESS
                && cudaDeviceSynchronize() == CUDA_SUCCESS
                && cudaGetLastError() == CUDA_SUCCESS;
        }
        if ok {
            let mut out = vec![0u8; n * BLOCK_LEN];
            ok = cudaMemcpy(
                out.as_mut_ptr().cast::<c_void>(),
                d_blocks,
                out.len(),
                CUDA_MEMCPY_D2H,
            ) == CUDA_SUCCESS;
            if ok {
                for (i, b) in blocks.iter_mut().enumerate() {
                    b.copy_from_slice(&out[i * BLOCK_LEN..(i + 1) * BLOCK_LEN]);
                }
            }
        }
        cudaFree(d_blocks);
        ok
    }
}

/// Encrypt `blocks` in place on the GPU, block `i` at index
/// `start_idx + i`. Returns false if the device path is unavailable or a
/// launch failed, leaving `blocks` untouched on failure.
pub fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) -> bool {
    match load_ctx() {
        Some(ctx) => {
            let schedule = crate::cuda_schedule::schedule_blob(key);
            launch(ctx, ctx.encrypt_fn.0, &schedule, blocks, start_idx)
        }
        None => false,
    }
}

pub fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) -> bool {
    match load_ctx() {
        Some(ctx) => {
            let schedule = crate::cuda_schedule::schedule_blob(key);
            launch(ctx, ctx.decrypt_fn.0, &schedule, blocks, start_idx)
        }
        None => false,
    }
}
