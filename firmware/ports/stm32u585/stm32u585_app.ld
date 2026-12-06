/* STM32U585xI Signed Application Slot A: 0x08024000..0x080FDFFF (872 KB).
   Preceded by:
     0x08000000..0x0801DFFF (120 KB): ironbond-boot (Hybrid PQ Bootloader)
     0x0801E000..0x0801FFFF (  8 KB): monotonic anti-rollback page
     0x08020000..0x08023FFF ( 16 KB): Slot A IBFW v2 header (fw_header_t)
   Followed by:
     0x08100000..0x081DDFFF (888 KB): Bank 2 A/B Update Staging Slot B
     0x081DE000..0x081DFFFF (  8 KB): Slot B commit marker page
     0x081F0000..0x081FFFFF ( 64 KB): Bank 2 flashstore (hw_stm32.c) */
ENTRY(Reset_Handler)

MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08024000, LENGTH = 872K
  SRAM1 (rw)  : ORIGIN = 0x20000000, LENGTH = 192K
  SRAM2 (rw)  : ORIGIN = 0x20030000, LENGTH = 64K   /* RDP1-protected from SWD + auto-erased on reset (SRAM2_RST=0) */
  SRAM3 (rw)  : ORIGIN = 0x20040000, LENGTH = 512K
}

PHDRS
{
  text   PT_LOAD FLAGS(5);   /* R X */
  data   PT_LOAD FLAGS(6);   /* R W, loaded from flash */
  bss    PT_LOAD FLAGS(6);   /* R W, zeroed at reset */
  secret PT_LOAD FLAGS(6);   /* R W, SRAM2 secret buffers zeroed at boot */
  heap   PT_LOAD FLAGS(6);
}

_sflash = ORIGIN(FLASH);
_estack = ORIGIN(SRAM3) + LENGTH(SRAM3);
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
  .data : { . = ALIGN(4); _sdata = .; *(.data) *(.data*) . = ALIGN(32); _edata = .; } > SRAM1 AT> FLASH :data
  _eflash = _sidata + (_edata - _sdata);
  .bss : { . = ALIGN(4); _sbss = .; __bss_start__ = _sbss; *(.bss) *(.bss*) *(COMMON) . = ALIGN(4);
           _ebss = .; __bss_end__ = _ebss; } > SRAM1 :bss
  .secret_bss (NOLOAD) : { . = ALIGN(4); _ssecret_bss = .; *(.secret_bss) *(.secret_bss*) . = ALIGN(4);
                           _esecret_bss = .; } > SRAM2 :secret
  ._user_heap_stack : { . = ALIGN(8); PROVIDE(_heap_start = .); PROVIDE(end = .); PROVIDE(_end = .);
                        . = . + _Min_Heap_Size; . = ALIGN(8);
                        PROVIDE(_heap_end = .); PROVIDE(_stack_limit = .);
                        . = . + _Min_Stack_Size; . = ALIGN(8); } > SRAM3 :heap
}
ASSERT(SIZEOF(.isr_vector) == 568, "STM32U585 vector table size must match APP_VT_WORDS (142 words)")
ASSERT((_eflash & 31) == 0, "Authenticated flash image must end on 32-byte MPU boundary")
ASSERT(_eflash <= ORIGIN(FLASH) + LENGTH(FLASH), "App flash overflow into flashstore")
ASSERT(_esecret_bss <= ORIGIN(SRAM2) + LENGTH(SRAM2), "SRAM2 secret section overflow")
ASSERT(_stack_limit + _Min_Stack_Size <= _estack, "RAM overflow: insufficient app stack headroom")
