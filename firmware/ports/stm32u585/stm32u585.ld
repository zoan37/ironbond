/* STM32U585xI: 2 MB flash, SRAM1+2+3 contiguous (192 + 64 + 512 KB). Non-secure,
   single image for now; TrustZone partitioning comes with the secure boot work. */
ENTRY(Reset_Handler)

MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 1984K   /* the last 64K: hw_storage (hw_stm32.c) */
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 768K
}

/* Explicit segments: code read+execute, RAM read+write, never both. (ELF flags
   are documentation on a Cortex-M; the MPU enforces it: TODO mark RAM execute-never.) */
PHDRS
{
  text PT_LOAD FLAGS(5);   /* R X */
  data PT_LOAD FLAGS(6);   /* R W, loaded from flash */
  bss  PT_LOAD FLAGS(6);   /* R W, zeroed at reset */
  heap PT_LOAD FLAGS(6);
}

_sflash = ORIGIN(FLASH);
_estack = ORIGIN(RAM) + LENGTH(RAM);
_Min_Heap_Size = 64K;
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
           _ebss = .; __bss_end__ = _ebss; } > RAM :bss
  ._user_heap_stack : { . = ALIGN(8); PROVIDE(_heap_start = .); PROVIDE(end = .); PROVIDE(_end = .);
                        . = . + _Min_Heap_Size; . = ALIGN(8);
                        PROVIDE(_heap_end = .); PROVIDE(_stack_limit = .);
                        . = . + _Min_Stack_Size; . = ALIGN(8); } > RAM :heap
}
ASSERT((_eflash & 31) == 0, "Flash image must end on 32-byte MPU boundary")
ASSERT(_eflash <= ORIGIN(FLASH) + LENGTH(FLASH), "Image flash overflow into flashstore")
ASSERT(_stack_limit + _Min_Stack_Size <= _estack, "RAM overflow: insufficient stack headroom")
