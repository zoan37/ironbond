/* STM32U585xI Hybrid PQ Bootloader:
     0x08000000..0x0801DFFF (120 KB): bootloader code + rodata
     0x0801E000..0x0801FFFF (  8 KB): monotonic anti-rollback page (never overwritten by boot .bin)
   Zero heap. */
ENTRY(Reset_Handler)

MEMORY
{
  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 120K
  RAM   (rw) : ORIGIN = 0x20000000, LENGTH = 768K
}

PHDRS
{
  text PT_LOAD FLAGS(5);   /* R X */
  data PT_LOAD FLAGS(6);   /* R W */
  bss  PT_LOAD FLAGS(6);   /* R W */
}

_sflash = ORIGIN(FLASH);
_estack = ORIGIN(RAM) + LENGTH(RAM);
_Min_Stack_Size = 64K;

SECTIONS
{
  .isr_vector : { . = ALIGN(4); KEEP(*(.isr_vector)) . = ALIGN(4); } > FLASH :text
  .text : { . = ALIGN(4); *(.text) *(.text*) *(.glue_7) *(.glue_7t) *(.eh_frame)
            KEEP(*(.init)) KEEP(*(.fini)) . = ALIGN(4); _etext = .; } > FLASH
  .rodata : { . = ALIGN(4); *(.rodata) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.extab : { *(.ARM.extab* .gnu.linkonce.armextab.*) } > FLASH
  .ARM : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; } > FLASH
  .preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array*)) PROVIDE_HIDDEN(__preinit_array_end = .); } > FLASH
  .init_array : { PROVIDE_HIDDEN(__init_array_start = .); KEEP(*(SORT(.init_array.*))) KEEP(*(.init_array*)) PROVIDE_HIDDEN(__init_array_end = .); } > FLASH
  .fini_array : { PROVIDE_HIDDEN(__fini_array_start = .); KEEP(*(SORT(.fini_array.*))) KEEP(*(.fini_array*)) PROVIDE_HIDDEN(__fini_array_end = .); . = ALIGN(32); } > FLASH

  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data) *(.data*) . = ALIGN(32); _edata = .; } > RAM AT> FLASH :data
  _eflash = _sidata + (_edata - _sdata);
  .bss : { . = ALIGN(4); _sbss = .; __bss_start__ = _sbss; *(.bss) *(.bss*) *(COMMON) . = ALIGN(4);
           _ebss = .; __bss_end__ = _ebss; . = ALIGN(8);
           PROVIDE(_heap_start = .); PROVIDE(_heap_end = .); PROVIDE(_stack_limit = .);
           PROVIDE(end = .); PROVIDE(_end = .); } > RAM :bss
}
ASSERT((_eflash & 31) == 0, "Bootloader flash image must end on 32-byte MPU boundary")
ASSERT(_eflash <= ORIGIN(FLASH) + LENGTH(FLASH), "Bootloader flash overflow into rollback page")
ASSERT(_stack_limit + _Min_Stack_Size <= _estack, "RAM overflow: insufficient boot stack headroom")
