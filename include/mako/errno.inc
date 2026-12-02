/* Structured error codes returned by mako assembly functions. */
#ifndef MAKO_ERRNO_INC
#define MAKO_ERRNO_INC

#define MAKO_OK              0
#define MAKO_ERR_INVALID     -1
#define MAKO_ERR_OVERFLOW    -2
#define MAKO_ERR_UNDERFLOW   -3
#define MAKO_ERR_BOUNDS      -4
#define MAKO_ERR_RLP_SYNTAX  -5
#define MAKO_ERR_RLP_CANON   -6
#define MAKO_ERR_OUT_OF_GAS  -7
#define MAKO_ERR_STACK_OVF   -8
#define MAKO_ERR_STACK_UDF   -9
#define MAKO_ERR_INVALID_OP  -10
#define MAKO_ERR_REVERT      -11
#define MAKO_ERR_IO          -12
#define MAKO_ERR_NOT_FOUND   -13
#define MAKO_ERR_FULL        -14
#define MAKO_ERR_CRYPTO      -15
#define MAKO_ERR_UNSUPPORTED -16

#endif /* MAKO_ERRNO_INC */
