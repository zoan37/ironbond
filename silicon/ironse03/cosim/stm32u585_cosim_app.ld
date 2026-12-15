MEMORY {
    FLASH (rx)  : ORIGIN = 0x08024000, LENGTH = 872K
    SRAM  (rwx) : ORIGIN = 0x20000000, LENGTH = 768K
}
SECTIONS {
    .text : {
        KEEP(*(.isr_vector))
        *(.text*)
        *(.rodata*)
    } > FLASH
    .data : { *(.data*) } > SRAM AT > FLASH
    .bss  : { *(.bss*) *(COMMON) } > SRAM
}
