#ifndef PAUTH_RELOC_H
#define PAUTH_RELOC_H

// Everything here is static and always inlined, so that the stage 1 can use it.

#include <stdint.h>

#ifndef R_AARCH64_AUTH_RELATIVE
#define R_AARCH64_AUTH_RELATIVE 0x411
#endif

#define PAUTH_INLINE static inline __attribute__((always_inline))

/* Decode the `schema` bits as:
 *  63   62    61:60  59:48   47:32           31:0
 * [AD] [res]  [key]  [res]  [discriminator] [addend]
 * And use them to correctly sign the `value`. `slot` only used when AD is on.
 */
PAUTH_INLINE uint64_t pauth_sign_schema(uint64_t value, uint64_t schema,
                                        const uint64_t *slot)
{
	uint64_t mod = (schema >> 32) & 0xffff; // 47:32
	if (schema >> 63) {
                uint64_t disc = (mod << 48);
                uint64_t addr_blend = (uint64_t)slot & 0xffffffffffffull;
		mod = disc | addr_blend;
        }

        /* Can't use `__builtin_ptrauth_sign_unauthenticated` as the key is not
         * a compile time constant. */
        unsigned key = (schema >> 60) & 3; // 61:60
	if (key == 0)
		__asm__ ("pacia %0, %1" : "+r"(value) : "r"(mod));
	else if (key == 1)
		__asm__ ("pacib %0, %1" : "+r"(value) : "r"(mod));
	else if (key == 2)
		__asm__ ("pacda %0, %1" : "+r"(value) : "r"(mod));
	else
		__asm__ ("pacdb %0, %1" : "+r"(value) : "r"(mod));
	return value;
}

/* Takes the schema stored at `slot` and overwrite `slot` with a signed
 * relocation. A null value stays unsigned. */
PAUTH_INLINE void pauth_apply(uint64_t *slot, uint64_t value)
{
	*slot = value ? pauth_sign_schema(value, *slot, slot) : 0;
}

/* Stage 1: apply ldso's own `R_AARCH64_AUTH_RELATIVE` relocations.
 *
 * This is done because Stage 2 can read static data, and a static can be
 * initialised with the address of a function, such as `error` in dynlink.c. If
 * it was left for later, the slot would still hold the raw schema.
 * With a zero discriminator schema reads as a null pointer and requires no
 * processing.
 *
 * `do_target_reloc()` skips `R_AARCH64_AUTH_RELATIVE` for `ldso` in stages 2
 * and 3, as by then the slots hold signed pointers (not raw schemas anymore).
 */
PAUTH_INLINE void pauth_stage1_relocs(uint64_t base, const uint64_t *rela,
                                      uint64_t rela_size)
{
	for (; rela_size; rela += 3, rela_size -= 3*sizeof(uint64_t))
		if ((uint32_t)rela[1] == R_AARCH64_AUTH_RELATIVE)
			pauth_apply((uint64_t *)(base + rela[0]), base + rela[2]);
}

#endif
