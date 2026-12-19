      *================================================================*
      * AEGIS-SHA256.cob — Zero-Extension Pure-COBOL FIPS 180-4        *
      * SHA-256, RFC 2104 HMAC-SHA256 & Constant-Time Tag Verifier     *
      * Architecture:                                                  *
      *   - 100% Portable ISO/IBM z/OS COBOL (zero CBL_* extensions)   *
      *   - Zero GMP decimal ops in compression loop (native uint32)   *
      *   - 4-byte REDEFINES + L1/L2 256x256 byte XOR/AND LUTs         *
      * Author: Jacob William Dishongh (@jdishongh3)                   *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-SHA256.

       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-INIT-FLAG                PIC 9(01) VALUE 0.
       01  WS-HEX-CHARS                PIC X(16)
                                       VALUE "0123456789ABCDEF".

       01  WS-POW2-TBL.
           05  WS-POW2                 USAGE BINARY-LONG UNSIGNED
                                       OCCURS 32.

      * 64 KB Byte-Wise XOR & AND Lookup Tables (Zero CBL_* Calls)
       01  WS-XOR-LUT.
           05  WS-XOR-ROW              OCCURS 256.
               10  WS-XOR-B            USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 256.
       01  WS-AND-LUT.
           05  WS-AND-ROW              OCCURS 256.
               10  WS-AND-B            USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 256.

      * Standard FIPS 180-4 SHA-256 Round Constants K[0..63]
       01  WS-K-INIT-DATA.
           05  FILLER PIC 9(10) VALUE 1116352408.
           05  FILLER PIC 9(10) VALUE 1899447441.
           05  FILLER PIC 9(10) VALUE 3049323471.
           05  FILLER PIC 9(10) VALUE 3921009573.
           05  FILLER PIC 9(10) VALUE 0961987163.
           05  FILLER PIC 9(10) VALUE 1508970993.
           05  FILLER PIC 9(10) VALUE 2453635748.
           05  FILLER PIC 9(10) VALUE 2870763221.
           05  FILLER PIC 9(10) VALUE 3624381080.
           05  FILLER PIC 9(10) VALUE 0310598401.
           05  FILLER PIC 9(10) VALUE 0607225278.
           05  FILLER PIC 9(10) VALUE 1426881987.
           05  FILLER PIC 9(10) VALUE 1925078388.
           05  FILLER PIC 9(10) VALUE 2162078206.
           05  FILLER PIC 9(10) VALUE 2614888103.
           05  FILLER PIC 9(10) VALUE 3248222580.
           05  FILLER PIC 9(10) VALUE 3835390401.
           05  FILLER PIC 9(10) VALUE 4022224774.
           05  FILLER PIC 9(10) VALUE 0264347078.
           05  FILLER PIC 9(10) VALUE 0604807628.
           05  FILLER PIC 9(10) VALUE 0770255983.
           05  FILLER PIC 9(10) VALUE 1249150122.
           05  FILLER PIC 9(10) VALUE 1555081692.
           05  FILLER PIC 9(10) VALUE 1996064986.
           05  FILLER PIC 9(10) VALUE 2554220882.
           05  FILLER PIC 9(10) VALUE 2821834349.
           05  FILLER PIC 9(10) VALUE 2952996808.
           05  FILLER PIC 9(10) VALUE 3210313671.
           05  FILLER PIC 9(10) VALUE 3336571891.
           05  FILLER PIC 9(10) VALUE 3584528711.
           05  FILLER PIC 9(10) VALUE 0113926993.
           05  FILLER PIC 9(10) VALUE 0338241895.
           05  FILLER PIC 9(10) VALUE 0666307205.
           05  FILLER PIC 9(10) VALUE 0773529912.
           05  FILLER PIC 9(10) VALUE 1294757372.
           05  FILLER PIC 9(10) VALUE 1396182291.
           05  FILLER PIC 9(10) VALUE 1695183700.
           05  FILLER PIC 9(10) VALUE 1986661051.
           05  FILLER PIC 9(10) VALUE 2177026350.
           05  FILLER PIC 9(10) VALUE 2456956037.
           05  FILLER PIC 9(10) VALUE 2730485921.
           05  FILLER PIC 9(10) VALUE 2820302411.
           05  FILLER PIC 9(10) VALUE 3259730800.
           05  FILLER PIC 9(10) VALUE 3345764771.
           05  FILLER PIC 9(10) VALUE 3516065817.
           05  FILLER PIC 9(10) VALUE 3600352804.
           05  FILLER PIC 9(10) VALUE 4094571909.
           05  FILLER PIC 9(10) VALUE 0275423344.
           05  FILLER PIC 9(10) VALUE 0430227734.
           05  FILLER PIC 9(10) VALUE 0506948616.
           05  FILLER PIC 9(10) VALUE 0659060556.
           05  FILLER PIC 9(10) VALUE 0883997877.
           05  FILLER PIC 9(10) VALUE 0958139571.
           05  FILLER PIC 9(10) VALUE 1322822218.
           05  FILLER PIC 9(10) VALUE 1537002063.
           05  FILLER PIC 9(10) VALUE 1747873779.
           05  FILLER PIC 9(10) VALUE 1955562222.
           05  FILLER PIC 9(10) VALUE 2024104815.
           05  FILLER PIC 9(10) VALUE 2227730452.
           05  FILLER PIC 9(10) VALUE 2361852424.
           05  FILLER PIC 9(10) VALUE 2428436474.
           05  FILLER PIC 9(10) VALUE 2756734187.
           05  FILLER PIC 9(10) VALUE 3204031479.
           05  FILLER PIC 9(10) VALUE 3329325298.
       01  WS-K-RAW REDEFINES WS-K-INIT-DATA.
           05  WS-K-DISP               PIC 9(10) OCCURS 64.
       01  WS-K-FAST.
           05  WS-K                    USAGE BINARY-LONG UNSIGNED
                                       OCCURS 64.

      * SHA-256 Byte Buffers
       01  WS-IN-LEN                   USAGE BINARY-LONG UNSIGNED.
       01  WS-IN-BYTES.
           05  WS-IN-B                 USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 640.
       01  WS-RAW-HASH.
           05  WS-OUT-B                USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 32.

       01  WS-H-STATE.
           05  WS-H                    USAGE BINARY-LONG UNSIGNED
                                       OCCURS 8.
       01  WS-W-SCHED.
           05  WS-W                    USAGE BINARY-LONG UNSIGNED
                                       OCCURS 64.

      * Native 32-Bit Working Registers + 4-Byte REDEFINES for LUT Ops
       01  WS-A                        USAGE BINARY-LONG UNSIGNED.
       01  WS-B                        USAGE BINARY-LONG UNSIGNED.
       01  WS-C                        USAGE BINARY-LONG UNSIGNED.
       01  WS-D                        USAGE BINARY-LONG UNSIGNED.
       01  WS-E                        USAGE BINARY-LONG UNSIGNED.
       01  WS-F                        USAGE BINARY-LONG UNSIGNED.
       01  WS-G                        USAGE BINARY-LONG UNSIGNED.
       01  WS-HV                       USAGE BINARY-LONG UNSIGNED.
       01  WS-S0                       USAGE BINARY-LONG UNSIGNED.
       01  WS-S1                       USAGE BINARY-LONG UNSIGNED.
       01  WS-CH                       USAGE BINARY-LONG UNSIGNED.
       01  WS-MAJ                      USAGE BINARY-LONG UNSIGNED.
       01  WS-T1                       USAGE BINARY-LONG UNSIGNED.
       01  WS-T2                       USAGE BINARY-LONG UNSIGNED.
       01  WS-TMP1                     USAGE BINARY-LONG UNSIGNED.
       01  WS-TMP2                     USAGE BINARY-LONG UNSIGNED.
       01  WS-VAL                      USAGE BINARY-LONG UNSIGNED.
       01  WS-HI                       USAGE BINARY-LONG UNSIGNED.
       01  WS-LO                       USAGE BINARY-LONG UNSIGNED.
       01  WS-ROTR                     USAGE BINARY-LONG UNSIGNED.
       01  WS-K-ROT                    USAGE BINARY-LONG UNSIGNED.
       01  WS-B0                       USAGE BINARY-LONG UNSIGNED.
       01  WS-B1                       USAGE BINARY-LONG UNSIGNED.
       01  WS-B2                       USAGE BINARY-LONG UNSIGNED.
       01  WS-B3                       USAGE BINARY-LONG UNSIGNED.

      * 4-Byte Overlay Registers for Pure-COBOL 32-Bit XOR / AND
       01  BW-A                        USAGE BINARY-LONG UNSIGNED.
       01  BW-A-ARR REDEFINES BW-A.
           05  BW-AB1                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-AB2                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-AB3                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-AB4                  USAGE BINARY-CHAR UNSIGNED.
       01  BW-B                        USAGE BINARY-LONG UNSIGNED.
       01  BW-B-ARR REDEFINES BW-B.
           05  BW-BB1                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-BB2                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-BB3                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-BB4                  USAGE BINARY-CHAR UNSIGNED.
       01  BW-R                        USAGE BINARY-LONG UNSIGNED.
       01  BW-R-ARR REDEFINES BW-R.
           05  BW-RB1                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-RB2                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-RB3                  USAGE BINARY-CHAR UNSIGNED.
           05  BW-RB4                  USAGE BINARY-CHAR UNSIGNED.

       01  WS-SCALARS.
           05  WS-NUM-BLK              USAGE BINARY-LONG UNSIGNED.
           05  WS-PAD-LEN              USAGE BINARY-LONG UNSIGNED.
           05  WS-BIT-LEN              USAGE BINARY-DOUBLE UNSIGNED.
           05  WS-BIT-REM              USAGE BINARY-LONG UNSIGNED.
           05  WS-BLK-OFF              USAGE BINARY-LONG UNSIGNED.
           05  WS-I                    USAGE BINARY-LONG UNSIGNED.
           05  WS-J                    USAGE BINARY-LONG UNSIGNED.
           05  WS-T                    USAGE BINARY-LONG UNSIGNED.
           05  WS-IDX                  USAGE BINARY-LONG UNSIGNED.
           05  WS-REM                  USAGE BINARY-LONG UNSIGNED.
           05  WS-HEX-POS              USAGE BINARY-LONG UNSIGNED.
           05  WS-HI-NIB               USAGE BINARY-LONG UNSIGNED.
           05  WS-LO-NIB               USAGE BINARY-LONG UNSIGNED.
           05  WS-DIFF-ACC             USAGE BINARY-LONG UNSIGNED.
           05  WS-TA                   USAGE BINARY-LONG UNSIGNED.
           05  WS-TB                   USAGE BINARY-LONG UNSIGNED.
           05  WS-BA                   USAGE BINARY-LONG UNSIGNED.
           05  WS-BB                   USAGE BINARY-LONG UNSIGNED.
           05  WS-AX                   USAGE BINARY-LONG UNSIGNED.
           05  WS-AA                   USAGE BINARY-LONG UNSIGNED.
           05  WS-WT                   USAGE BINARY-LONG UNSIGNED.
           05  WS-BIT                  USAGE BINARY-LONG UNSIGNED.

      * HMAC-SHA256 Key Block (64 bytes) & Inner Digest (32 bytes)
       01  WS-HMAC-WORK.
           05  WS-K0                   USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 64.
           05  WS-INNER                USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 32.
           05  WS-BCH-A                PIC X(01).
           05  WS-BCH-A-U REDEFINES WS-BCH-A
                                       USAGE BINARY-CHAR UNSIGNED.
           05  WS-BCH-B                PIC X(01).
           05  WS-BCH-B-U REDEFINES WS-BCH-B
                                       USAGE BINARY-CHAR UNSIGNED.

       LINKAGE SECTION.
       COPY "AEGIS-SHA256-WK.cpy".

       PROCEDURE DIVISION USING AEGIS-CRYPTO-BLK.
       0000-MAIN.
           IF WS-INIT-FLAG = 0
               PERFORM 9000-INIT-TABLES
               MOVE 1 TO WS-INIT-FLAG
           END-IF

           EVALUATE AC-MODE
               WHEN "SHA "
                   PERFORM 1000-EXEC-SHA256
               WHEN "HMAC"
                   PERFORM 2000-EXEC-HMAC
               WHEN "CEQ "
                   PERFORM 3000-EXEC-CONST-EQ
               WHEN OTHER
                   MOVE ALL "0" TO AC-DIGEST-HEX
                   MOVE 0 TO AC-CMP-EQUAL
           END-EVALUATE

           GOBACK.

      *----------------------------------------------------------------*
      * 1000: Pure-COBOL FIPS 180-4 SHA-256 Entry                      *
      *----------------------------------------------------------------*
       1000-EXEC-SHA256.
           MOVE AC-MSG-LEN TO WS-IN-LEN
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > WS-IN-LEN
               MOVE AC-MSG-BUF(WS-I:1) TO WS-BCH-A
               MOVE WS-BCH-A-U TO WS-IN-B(WS-I)
           END-PERFORM
           PERFORM 4000-SHA256-CORE
           PERFORM 5000-FORMAT-HEX.

      *----------------------------------------------------------------*
      * 2000: Pure-COBOL RFC 2104 HMAC-SHA256 Entry                    *
      *----------------------------------------------------------------*
       2000-EXEC-HMAC.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               MOVE 0 TO WS-K0(WS-I)
           END-PERFORM

           IF AC-KEY-LEN > 64
               MOVE AC-KEY-LEN TO WS-IN-LEN
               PERFORM VARYING WS-I FROM 1 BY 1
                   UNTIL WS-I > WS-IN-LEN
                   MOVE AC-KEY-BUF(WS-I:1) TO WS-BCH-A
                   MOVE WS-BCH-A-U TO WS-IN-B(WS-I)
               END-PERFORM
               PERFORM 4000-SHA256-CORE
               PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
                   MOVE WS-OUT-B(WS-I) TO WS-K0(WS-I)
               END-PERFORM
           ELSE
               PERFORM VARYING WS-I FROM 1 BY 1
                   UNTIL WS-I > AC-KEY-LEN
                   MOVE AC-KEY-BUF(WS-I:1) TO WS-BCH-A
                   MOVE WS-BCH-A-U TO WS-K0(WS-I)
               END-PERFORM
           END-IF

      *    Inner hash: SHA256( (K0 XOR 0x36) || MSG )
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               MOVE WS-XOR-B(WS-K0(WS-I) + 1, 55) TO WS-IN-B(WS-I)
           END-PERFORM
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > AC-MSG-LEN
               ADD 64 TO WS-I GIVING WS-IDX
               MOVE AC-MSG-BUF(WS-I:1) TO WS-BCH-A
               MOVE WS-BCH-A-U TO WS-IN-B(WS-IDX)
           END-PERFORM
           ADD 64 TO AC-MSG-LEN GIVING WS-IN-LEN
           PERFORM 4000-SHA256-CORE

           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
               MOVE WS-OUT-B(WS-I) TO WS-INNER(WS-I)
           END-PERFORM

      *    Outer hash: SHA256( (K0 XOR 0x5C) || INNER_32 )
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               MOVE WS-XOR-B(WS-K0(WS-I) + 1, 93) TO WS-IN-B(WS-I)
           END-PERFORM
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
               ADD 64 TO WS-I GIVING WS-IDX
               MOVE WS-INNER(WS-I) TO WS-IN-B(WS-IDX)
           END-PERFORM
           MOVE 96 TO WS-IN-LEN
           PERFORM 4000-SHA256-CORE
           PERFORM 5000-FORMAT-HEX.

      *----------------------------------------------------------------*
      * 3000: Constant-Time 64-Byte Hex Comparison (Zero Early Exit)   *
      *----------------------------------------------------------------*
       3000-EXEC-CONST-EQ.
           MOVE 0 TO WS-DIFF-ACC
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               MOVE AC-DIGEST-HEX(WS-I:1) TO WS-BCH-A
               MOVE AC-CMP-HEX(WS-I:1) TO WS-BCH-B
               ADD WS-XOR-B(WS-BCH-A-U + 1, WS-BCH-B-U + 1)
                   TO WS-DIFF-ACC
           END-PERFORM
           IF WS-DIFF-ACC = 0
               MOVE 1 TO AC-CMP-EQUAL
           ELSE
               MOVE 0 TO AC-CMP-EQUAL
           END-IF.

      *----------------------------------------------------------------*
      * 4000: FIPS 180-4 SHA-256 Compression Core                      *
      *----------------------------------------------------------------*
       4000-SHA256-CORE.
           MULTIPLY WS-IN-LEN BY 8 GIVING WS-BIT-LEN
           ADD 1 TO WS-IN-LEN GIVING WS-IDX
           MOVE 128 TO WS-IN-B(WS-IDX)

           DIVIDE WS-IN-LEN BY 64 GIVING WS-NUM-BLK REMAINDER WS-REM
           IF WS-REM >= 56
               ADD 2 TO WS-NUM-BLK
           ELSE
               ADD 1 TO WS-NUM-BLK
           END-IF
           MULTIPLY WS-NUM-BLK BY 64 GIVING WS-PAD-LEN

           ADD 2 TO WS-IN-LEN GIVING WS-I
           SUBTRACT 8 FROM WS-PAD-LEN GIVING WS-IDX
           PERFORM UNTIL WS-I > WS-IDX
               MOVE 0 TO WS-IN-B(WS-I)
               ADD 1 TO WS-I
           END-PERFORM

      *    Append 64-bit big-endian bit length
           PERFORM VARYING WS-I FROM 0 BY 1 UNTIL WS-I > 7
               SUBTRACT WS-I FROM WS-PAD-LEN GIVING WS-IDX
               DIVIDE WS-BIT-LEN BY 256
                   GIVING WS-BIT-LEN REMAINDER WS-BIT-REM
               MOVE WS-BIT-REM TO WS-IN-B(WS-IDX)
           END-PERFORM

      *    Initial Hash Values H0..H7 (FIPS 180-4 Sec 5.3.3)
           MOVE 1779033703 TO WS-H(1)
           MOVE 3144134277 TO WS-H(2)
           MOVE 1013904242 TO WS-H(3)
           MOVE 2773480762 TO WS-H(4)
           MOVE 1359893119 TO WS-H(5)
           MOVE 2600822924 TO WS-H(6)
           MOVE 0528734635 TO WS-H(7)
           MOVE 1541459225 TO WS-H(8)

           PERFORM VARYING WS-J FROM 0 BY 1
               UNTIL WS-J >= WS-NUM-BLK
               MULTIPLY WS-J BY 64 GIVING WS-BLK-OFF
               PERFORM 4100-COMPRESS-BLOCK
           END-PERFORM

      *    Extract 32 raw digest bytes from H(1..8)
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 8
               MOVE WS-H(WS-I) TO WS-VAL
               MULTIPLY WS-I BY 4 GIVING WS-IDX
               DIVIDE WS-VAL BY 256 GIVING WS-VAL REMAINDER WS-REM
               MOVE WS-REM TO WS-OUT-B(WS-IDX)
               SUBTRACT 1 FROM WS-IDX
               DIVIDE WS-VAL BY 256 GIVING WS-VAL REMAINDER WS-REM
               MOVE WS-REM TO WS-OUT-B(WS-IDX)
               SUBTRACT 1 FROM WS-IDX
               DIVIDE WS-VAL BY 256 GIVING WS-VAL REMAINDER WS-REM
               MOVE WS-REM TO WS-OUT-B(WS-IDX)
               SUBTRACT 1 FROM WS-IDX
               MOVE WS-VAL TO WS-OUT-B(WS-IDX)
           END-PERFORM.

       4100-COMPRESS-BLOCK.
      *    Load W(1..16) big-endian 32-bit words
           PERFORM VARYING WS-T FROM 1 BY 1 UNTIL WS-T > 16
               SUBTRACT 1 FROM WS-T GIVING WS-IDX
               MULTIPLY WS-IDX BY 4 GIVING WS-IDX
               ADD WS-BLK-OFF TO WS-IDX
               ADD 1 TO WS-IDX
               MOVE WS-IN-B(WS-IDX) TO WS-B0
               MULTIPLY WS-B0 BY 16777216 GIVING WS-B0
               MOVE WS-IN-B(WS-IDX + 1) TO WS-B1
               MULTIPLY WS-B1 BY 65536 GIVING WS-B1
               MOVE WS-IN-B(WS-IDX + 2) TO WS-B2
               MULTIPLY WS-B2 BY 256 GIVING WS-B2
               MOVE WS-IN-B(WS-IDX + 3) TO WS-B3
               ADD WS-B0 TO WS-B1
               ADD WS-B2 TO WS-B1
               ADD WS-B3 TO WS-B1
               MOVE WS-B1 TO WS-W(WS-T)
           END-PERFORM

      *    Message schedule expansion W(17..64)
           PERFORM VARYING WS-T FROM 17 BY 1 UNTIL WS-T > 64
               MOVE WS-W(WS-T - 15) TO WS-VAL
               MOVE 7 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-A
               MOVE 18 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO BW-A
               DIVIDE WS-VAL BY 8 GIVING BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-S0

               MOVE WS-W(WS-T - 2) TO WS-VAL
               MOVE 17 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-A
               MOVE 19 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO BW-A
               DIVIDE WS-VAL BY 1024 GIVING BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-S1

               MOVE WS-W(WS-T - 16) TO WS-TMP1
               ADD WS-S0 TO WS-TMP1
               ADD WS-W(WS-T - 7) TO WS-TMP1
               ADD WS-S1 TO WS-TMP1
               MOVE WS-TMP1 TO WS-W(WS-T)
           END-PERFORM

           MOVE WS-H(1) TO WS-A
           MOVE WS-H(2) TO WS-B
           MOVE WS-H(3) TO WS-C
           MOVE WS-H(4) TO WS-D
           MOVE WS-H(5) TO WS-E
           MOVE WS-H(6) TO WS-F
           MOVE WS-H(7) TO WS-G
           MOVE WS-H(8) TO WS-HV

      *    64 Compression Rounds (100% Native 32-Bit + Byte LUT)
           PERFORM VARYING WS-T FROM 1 BY 1 UNTIL WS-T > 64
               MOVE WS-E TO WS-VAL
               MOVE 6 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-A
               MOVE 11 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO BW-A
               MOVE 25 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-S1

               MOVE WS-E TO BW-A
               MOVE WS-F TO BW-B
               PERFORM 8200-AND32
               MOVE BW-R TO WS-TMP1
               SUBTRACT WS-E FROM 4294967295 GIVING BW-A
               MOVE WS-G TO BW-B
               PERFORM 8200-AND32
               MOVE WS-TMP1 TO BW-A
               MOVE BW-R TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-CH

               MOVE WS-HV TO WS-T1
               ADD WS-S1 TO WS-T1
               ADD WS-CH TO WS-T1
               ADD WS-K(WS-T) TO WS-T1
               ADD WS-W(WS-T) TO WS-T1

               MOVE WS-A TO WS-VAL
               MOVE 2 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-A
               MOVE 13 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO BW-A
               MOVE 22 TO WS-K-ROT
               PERFORM 8300-ROTR32
               MOVE WS-ROTR TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-S0

               MOVE WS-A TO BW-A
               MOVE WS-B TO BW-B
               PERFORM 8200-AND32
               MOVE BW-R TO WS-TMP1
               MOVE WS-A TO BW-A
               MOVE WS-C TO BW-B
               PERFORM 8200-AND32
               MOVE WS-TMP1 TO BW-A
               MOVE BW-R TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-TMP2
               MOVE WS-B TO BW-A
               MOVE WS-C TO BW-B
               PERFORM 8200-AND32
               MOVE WS-TMP2 TO BW-A
               MOVE BW-R TO BW-B
               PERFORM 8000-XOR32
               MOVE BW-R TO WS-MAJ

               MOVE WS-S0 TO WS-T2
               ADD WS-MAJ TO WS-T2

               MOVE WS-G TO WS-HV
               MOVE WS-F TO WS-G
               MOVE WS-E TO WS-F
               MOVE WS-D TO WS-E
               ADD WS-T1 TO WS-E
               MOVE WS-C TO WS-D
               MOVE WS-B TO WS-C
               MOVE WS-A TO WS-B
               MOVE WS-T1 TO WS-A
               ADD WS-T2 TO WS-A
           END-PERFORM

           ADD WS-A TO WS-H(1)
           ADD WS-B TO WS-H(2)
           ADD WS-C TO WS-H(3)
           ADD WS-D TO WS-H(4)
           ADD WS-E TO WS-H(5)
           ADD WS-F TO WS-H(6)
           ADD WS-G TO WS-H(7)
           ADD WS-HV TO WS-H(8).

       5000-FORMAT-HEX.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
               DIVIDE WS-OUT-B(WS-I) BY 16
                   GIVING WS-HI-NIB REMAINDER WS-LO-NIB
               SUBTRACT 1 FROM WS-I GIVING WS-HEX-POS
               MULTIPLY WS-HEX-POS BY 2 GIVING WS-HEX-POS
               ADD 1 TO WS-HEX-POS
               MOVE WS-HEX-CHARS(WS-HI-NIB + 1:1)
                   TO AC-DIGEST-HEX(WS-HEX-POS:1)
               MOVE WS-HEX-CHARS(WS-LO-NIB + 1:1)
                   TO AC-DIGEST-HEX(WS-HEX-POS + 1:1)
           END-PERFORM.

      *----------------------------------------------------------------*
      * 8000..8300: 4-Byte REDEFINES L1-LUT Bitwise Ops (Zero Calls!)  *
      *----------------------------------------------------------------*
       8000-XOR32.
           MOVE WS-XOR-B(BW-AB1 + 1, BW-BB1 + 1) TO BW-RB1
           MOVE WS-XOR-B(BW-AB2 + 1, BW-BB2 + 1) TO BW-RB2
           MOVE WS-XOR-B(BW-AB3 + 1, BW-BB3 + 1) TO BW-RB3
           MOVE WS-XOR-B(BW-AB4 + 1, BW-BB4 + 1) TO BW-RB4.

       8200-AND32.
           MOVE WS-AND-B(BW-AB1 + 1, BW-BB1 + 1) TO BW-RB1
           MOVE WS-AND-B(BW-AB2 + 1, BW-BB2 + 1) TO BW-RB2
           MOVE WS-AND-B(BW-AB3 + 1, BW-BB3 + 1) TO BW-RB3
           MOVE WS-AND-B(BW-AB4 + 1, BW-BB4 + 1) TO BW-RB4.

       8300-ROTR32.
           DIVIDE WS-VAL BY WS-POW2(WS-K-ROT + 1)
               GIVING WS-HI REMAINDER WS-LO
           SUBTRACT WS-K-ROT FROM 33 GIVING WS-IDX
           MULTIPLY WS-LO BY WS-POW2(WS-IDX) GIVING WS-ROTR
           ADD WS-HI TO WS-ROTR.

       9000-INIT-TABLES.
           MOVE 1 TO WS-VAL
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
               MOVE WS-VAL TO WS-POW2(WS-I)
               MULTIPLY WS-VAL BY 2 GIVING WS-VAL
           END-PERFORM

           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               MOVE WS-K-DISP(WS-I) TO WS-K(WS-I)
           END-PERFORM

           PERFORM VARYING WS-I FROM 0 BY 1 UNTIL WS-I > 255
               PERFORM VARYING WS-J FROM 0 BY 1 UNTIL WS-J > 255
                   MOVE WS-I TO WS-TA
                   MOVE WS-J TO WS-TB
                   MOVE 0 TO WS-AX WS-AA
                   MOVE 1 TO WS-WT
                   PERFORM VARYING WS-BIT FROM 1 BY 1
                       UNTIL WS-BIT > 8
                       DIVIDE WS-TA BY 2 GIVING WS-TA REMAINDER WS-BA
                       DIVIDE WS-TB BY 2 GIVING WS-TB REMAINDER WS-BB
                       IF WS-BA NOT = WS-BB
                           ADD WS-WT TO WS-AX
                       END-IF
                       IF WS-BA = 1 AND WS-BB = 1
                           ADD WS-WT TO WS-AA
                       END-IF
                       MULTIPLY WS-WT BY 2 GIVING WS-WT
                   END-PERFORM
                   MOVE WS-AX TO WS-XOR-B(WS-I + 1, WS-J + 1)
                   MOVE WS-AA TO WS-AND-B(WS-I + 1, WS-J + 1)
               END-PERFORM
           END-PERFORM.
