	.text
	.globl _start
	.extern __imp_GetStdHandle
	.extern __imp_WriteFile
_start:
	subq $0x28, %rsp
	movq $0xfffffffffffffff3, %rcx
	call __imp_GetStdHandle
	movq %rax, %rdi
	leaq msg(%rip), %rsi
	movq $18, %rdx
	leaq written(%rip), %r9
	movq $0, %r8
	call __imp_WriteFile
	movq $42, %rax
	ret
	.data
msg:	.ascii "HELLO RUSTNT DISK\n"
	.balign 8
written:	.zero 8
