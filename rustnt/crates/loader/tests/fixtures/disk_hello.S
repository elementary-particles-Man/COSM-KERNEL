	.text
	.globl _start
	.extern __imp_GetStdHandle
	.extern __imp_WriteFile
_start:
	subq $0x28, %rsp
	movq $0xfffffffffffffff5, %rcx
	call *__imp_GetStdHandle(%rip)
	movq %rax, %rcx
	leaq msg(%rip), %rdx
	movq $18, %r8
	leaq written(%rip), %r9
	call *__imp_WriteFile(%rip)
	movq $42, %rax
	addq $0x28, %rsp
	ret
	.data
msg:	.ascii "HELLO RUSTNT DISK\n"
	.balign 8
written:	.zero 8
