ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  rodata PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
  stack PT_LOAD FLAGS(6);
}
__shift = 0xFFFFFFFF80000000 - 0x80200000;
SECTIONS {
  . = 0xFFFFFFFF80000000;
  __kernel_start = .;
  .text.boot : AT(ADDR(.text.boot) - __shift) { *(.text.boot) } :text
  .text.fast : AT(ADDR(.text.fast) - __shift) { *(.text.fast*) } :text
  .text : AT(ADDR(.text) - __shift) { *(.text .text.*) } :text
  . = ALIGN(4096);
  __rodata_start = .;
  .rodata : AT(ADDR(.rodata) - __shift) { *(.rodata .rodata.* .srodata .srodata.*) } :rodata
  . = ALIGN(4096);
  __data_start = .;
  .data : AT(ADDR(.data) - __shift) { *(.data .data.* .sdata .sdata.*) *(.got .got.*) } :data
  . = ALIGN(8);
  .bss : AT(ADDR(.bss) - __shift) { __bss_start = .; *(.sbss .sbss.* .bss .bss.*) *(COMMON) . = ALIGN(8); __bss_end = .; } :data
  . = ALIGN(4096);
  __data_end = .;
  . += 4096;
  .boot_stack (NOLOAD) : AT(ADDR(.boot_stack) - __shift) { *(.boot_stack) } :stack
  __kernel_end = .;
  /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) *(.riscv.attributes) }
}
