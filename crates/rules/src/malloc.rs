//! Memory allocator.
//!
//! Checks that a hardened memory allocator is preloaded system-wide, to make
//! heap memory corruption harder to exploit.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::malloc;

pub fn add_checks(r: &mut Registry) {
    // check::Check::new(
    //     "LIB_001",
    //     "Hardened malloc `libhardened_malloc` is preloaded system-wide",
    //     vec!["malloc", "workstation"],
    //     malloc::has_libhardened_malloc,
    //     vec![malloc::init_ld_so_preload],
    // ).register(r);

    check::Check::new(
        "LIB_001",
        "Hardened malloc `scudo` is preloaded system-wide",
        Severity::Medium,
        vec!["malloc", "workstation"],
        malloc::has_scudo_malloc,
        vec![malloc::init_ld_so_preload],
    )
    .with_description("Scudo hardened allocators deterministically detect or mitigate common heap-corruption primitives: use-after-free, double-free, out-of-bounds writes, type confusion across slabs; that the default glibc allocator leaves exploitable. Without one, heap bugs in any setuid or network-facing process are far easier to weaponize. Defense-in-depth to prevent bug exploitation.")
    .with_fix("Install scudo and add the path of `libscudo.so` to `/etc/ld.so.preload`.")
    .register(r);
}
