/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * Entered by a direct branch from the kernel's original paging_init entry.
 * Save the original kernel caller's nonvolatile state in a fixed assembly
 * frame. C compiler prologues are deliberately irrelevant to its layout.
 * The relocated start routine returns through kp_return_to_kernel below;
 * it must never return to the overwritten map region.
 */
.text
.align 2
.global _paging_init
.type _paging_init, %function
_paging_init:
    stp x29, x30, [sp, #-96]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    mov x0, sp
    b map_paging_init
.size _paging_init, .-_paging_init

.section .kp.return.text, "ax"
.align 2
.global kp_return_to_kernel
.type kp_return_to_kernel, %function
kp_return_to_kernel:
    ldp x19, x20, [x0, #16]
    ldp x21, x22, [x0, #32]
    ldp x23, x24, [x0, #48]
    ldp x25, x26, [x0, #64]
    ldp x27, x28, [x0, #80]
    ldp x29, x30, [x0]
    add sp, x0, #96
    ret
.size kp_return_to_kernel, .-kp_return_to_kernel
