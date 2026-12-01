// Copyright 2018 Developers of the Rand project.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Thread-local random number generator

// CONSOLE PATCH (CONSOLE-FIPS-RNG-PATCH.md): every byte comes from the AWS-LC FIPS 3.1.0
// module's DRBG (CMVP #5314) through `RAND_bytes`; the upstream ChaCha12 generator is gone from
// this path. There is no fallback: a module failure panics, as upstream's reseed failure does.
use core::convert::Infallible;
use core::marker::PhantomData;
use std::fmt;
use std::rc::Rc;

use super::SysError;
use rand_core::{TryCryptoRng, TryRng};

/// The one output path of [`ThreadRng`]: the module's `RAND_bytes`. Not inlined, so the shipped
/// objects show it calling the module (the Console's FIPS RNG check reads its disassembly).
#[inline(never)]
fn fill_from_module(dest: &mut [u8]) {
    if dest.is_empty() {
        return;
    }
    // SAFETY: `dest` is valid for writes of `dest.len()` bytes for the duration of the call.
    let status = unsafe { aws_lc_fips_sys::RAND_bytes(dest.as_mut_ptr(), dest.len()) };
    if status != 1 {
        panic!("ThreadRng: the FIPS module's RAND_bytes failed (status {status})");
    }
}

/// A reference to the thread-local generator
///
/// This type is a reference to a lazily-initialized thread-local generator.
/// An instance can be obtained via [`rand::rng()`][crate::rng()] or via
/// [`ThreadRng::default()`].
/// The handle cannot be passed between threads (is not `Send` or `Sync`).
///
/// # Security
///
/// Security must be considered relative to a threat model and validation
/// requirements. The Rand project can provide no guarantee of fitness for
/// purpose. The design criteria for `ThreadRng` are as follows:
///
/// - CONSOLE PATCH: seeding and reseeding are the FIPS module DRBG's own (no `SysRng`).
///   Limitation: there is no automatic reseeding on process fork (see [below](#fork)).
/// - A rigorously analyzed, unpredictable (cryptographic) pseudo-random generator
///   (see [the book on security](https://rust-random.github.io/book/guide-rngs.html#security)).
///   CONSOLE PATCH: the generator is the AWS-LC FIPS 3.1.0 module's DRBG (CMVP #5314,
///   `RAND_bytes`), which seeds and reseeds itself; there is no local state.
///   See also [`StdRng`] documentation.
/// - Not to leak internal state through [`Debug`] or serialization
///   implementations.
/// - No further protections exist to in-memory state. In particular, the
///   implementation is not required to zero memory on exit (of the process or
///   thread). (This may change in the future.)
/// - Be fast enough for general-purpose usage. Note in particular that
///   `ThreadRng` is designed to be a "fast, reasonably secure generator"
///   (where "reasonably secure" implies the above criteria).
///
/// We leave it to the user to determine whether this generator meets their
/// security requirements. For an alternative, see [`SysRng`].
///
/// # Forks and interrupts
///
/// `ThreadRng` is not automatically reseeded on fork. It is recommended to
/// explicitly call [`ThreadRng::reseed`] immediately after a fork, for example:
/// ```ignore
/// fn do_fork() {
///     let pid = unsafe { libc::fork() };
///     if pid == 0 {
///         // Reseed ThreadRng in child processes:
///         rand::rng().reseed();
///     }
/// }
/// ```
///
/// Methods on `ThreadRng` are not reentrant-safe and thus should not be called
/// from an interrupt (e.g. a fork handler) unless it can be guaranteed that no
/// other method on the same `ThreadRng` is currently executing.
///
/// # Panics
///
/// CONSOLE PATCH: implementations of [`TryRng`] and [`Rng`] panic if the FIPS module's
/// `RAND_bytes` fails (the module is in an error state); there is no fallback generator.
///
/// [`StdRng`]: crate::rngs::StdRng
/// [`Rng`]: rand_core::Rng
#[derive(Clone)]
pub struct ThreadRng {
    // Rc is explicitly !Send and !Sync (kept: the upstream handle is neither)
    _not_send: PhantomData<Rc<()>>,
}

impl ThreadRng {
    /// Immediately reseed the generator
    ///
    /// CONSOLE PATCH: there is no local state or cache to discard; the module's DRBG
    /// reseeds itself (SP 800-90A), so this always succeeds.
    pub fn reseed(&mut self) -> Result<(), SysError> {
        Ok(())
    }
}

/// Debug implementation does not leak internal state
impl fmt::Debug for ThreadRng {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        write!(fmt, "ThreadRng {{ .. }}")
    }
}

/// Access a fast, pre-initialized generator
///
/// This is a handle to the local [`ThreadRng`].
///
/// See also [`crate::rngs`] for alternatives.
///
/// # Example
///
/// ```
/// use rand::prelude::*;
///
/// # fn main() {
///
/// let mut numbers = [1, 2, 3, 4, 5];
/// numbers.shuffle(&mut rand::rng());
/// println!("Numbers: {numbers:?}");
///
/// // Using a local binding avoids an initialization-check on each usage:
/// let mut rng = rand::rng();
///
/// println!("True or false: {}", rng.random::<bool>());
/// println!("A simulated die roll: {}", rng.random_range(1..=6));
/// # }
/// ```
///
/// # Security
///
/// Refer to [`ThreadRng#Security`].
///
/// # Panics
///
/// CONSOLE PATCH: this method does not panic; output calls panic if the module's `RAND_bytes` fails.
pub fn rng() -> ThreadRng {
    ThreadRng {
        _not_send: PhantomData,
    }
}

impl Default for ThreadRng {
    fn default() -> ThreadRng {
        rng()
    }
}

impl TryRng for ThreadRng {
    type Error = Infallible;

    #[inline(always)]
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        fill_from_module(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    #[inline(always)]
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        fill_from_module(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    #[inline(always)]
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        fill_from_module(dest);
        Ok(())
    }
}

impl TryCryptoRng for ThreadRng {}

#[cfg(test)]
mod test {
    #[test]
    fn test_thread_rng() {
        use crate::RngExt;
        let mut r = crate::rng();
        r.random::<i32>();
        assert_eq!(r.random_range(0..1), 0);
    }

    #[test]
    fn test_debug_output() {
        // We don't care about the exact output here, but it must not include
        // private CSPRNG state or the cache stored by BlockRng!
        assert_eq!(std::format!("{:?}", crate::rng()), "ThreadRng { .. }");
    }
}
