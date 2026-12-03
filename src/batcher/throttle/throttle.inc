/* DA Backlog ThrottleController struct layout & constants (Q15 fixed-point). */
#ifndef MAKO_BATCHER_THROTTLE_INC
#define MAKO_BATCHER_THROTTLE_INC

/* ThrottleConfig (64 bytes, 8-byte aligned, Q15 scale = 1 << 15 = 32768). */
#define THR_START_BYTES     0
#define THR_FULL_BYTES      8
#define THR_MAX_INTENSITY   16   /* Q15 fixed-point in [0, 32768] */
#define THR_BLOCK_LOWER     24
#define THR_BLOCK_UPPER     32
#define THR_TX_LOWER        40
#define THR_TX_UPPER        48
#define THR_STRATEGY        56   /* 0=OFF, 1=STEP, 2=LINEAR, 3=QUADRATIC */
#define THR_CFG_SIZE        64

#define THR_STRAT_OFF       0
#define THR_STRAT_STEP      1
#define THR_STRAT_LINEAR    2
#define THR_STRAT_QUADRATIC 3

#define THR_Q15_SHIFT       15
#define THR_Q15_ONE         32768
#define THR_Q15_HALF        16384

#endif /* MAKO_BATCHER_THROTTLE_INC */
