/* Emulator-only layout for the fault simulator: one flat RAM region holding
   code, data, heap and stack. Never used for a real device. */
ENTRY(fs_boot_good)
MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 2M }
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS
{
  .text : { *(.text*) *(.rodata*) . = ALIGN(8); } > RAM
  .data : { *(.data*) . = ALIGN(8); } > RAM
  .bss  : { __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end = .; } > RAM
  . = ALIGN(8);
  PROVIDE(end = .);
  _heap_start = .;
  _heap_end = _estack - 0x4000;
}
