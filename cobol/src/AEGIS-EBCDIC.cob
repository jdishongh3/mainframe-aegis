      *================================================================*
      * AEGIS-EBCDIC.cob — IBM Code Page 037 (CP037) Transcoder &      *
      * Fixed-Width Mainframe Frame-Smuggling / Control-Byte Scanner   *
      * Modes:                                                         *
      *   "SCAN" = Reject control/NEL/non-ASCII bytes + verify CP037   *
      *            bijective round-trip parity E2A(A2E(b)) == b        *
      *   "A2E " = Transcode ASCII buffer to IBM EBCDIC CP037 bytes    *
      *   "E2A " = Transcode IBM EBCDIC CP037 bytes back to ASCII      *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-EBCDIC.

       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-INIT-DONE                PIC 9(01) VALUE 0.
       01  WS-I                        PIC 9(04) COMP-5.
       01  WS-ORD                      PIC 9(04) COMP-5.
       01  WS-EBC                      PIC 9(04) COMP-5.
       01  WS-BACK                     PIC 9(04) COMP-5.

       01  WS-A2E-TBL.
           05  WS-A2E                  PIC 9(04) COMP-5 OCCURS 256.
       01  WS-E2A-TBL.
           05  WS-E2A                  PIC 9(04) COMP-5 OCCURS 256.

      * Printable ASCII 0x20..0x7E mapped to exact IBM CP037 EBCDIC
      * 95 entries (indices 32..126)
       01  WS-CP037-DATA.
      *    0x20..0x2F: SP ! " # $ % & ' ( ) * + , - . /
           05  FILLER PIC 9(03) VALUE 064.
           05  FILLER PIC 9(03) VALUE 090.
           05  FILLER PIC 9(03) VALUE 127.
           05  FILLER PIC 9(03) VALUE 123.
           05  FILLER PIC 9(03) VALUE 091.
           05  FILLER PIC 9(03) VALUE 108.
           05  FILLER PIC 9(03) VALUE 080.
           05  FILLER PIC 9(03) VALUE 125.
           05  FILLER PIC 9(03) VALUE 077.
           05  FILLER PIC 9(03) VALUE 093.
           05  FILLER PIC 9(03) VALUE 092.
           05  FILLER PIC 9(03) VALUE 078.
           05  FILLER PIC 9(03) VALUE 107.
           05  FILLER PIC 9(03) VALUE 096.
           05  FILLER PIC 9(03) VALUE 075.
           05  FILLER PIC 9(03) VALUE 097.
      *    0x30..0x39: 0..9 -> 0xF0..0xF9 (240..249)
           05  FILLER PIC 9(03) VALUE 240.
           05  FILLER PIC 9(03) VALUE 241.
           05  FILLER PIC 9(03) VALUE 242.
           05  FILLER PIC 9(03) VALUE 243.
           05  FILLER PIC 9(03) VALUE 244.
           05  FILLER PIC 9(03) VALUE 245.
           05  FILLER PIC 9(03) VALUE 246.
           05  FILLER PIC 9(03) VALUE 247.
           05  FILLER PIC 9(03) VALUE 248.
           05  FILLER PIC 9(03) VALUE 249.
      *    0x3A..0x40: : ; < = > ? @
           05  FILLER PIC 9(03) VALUE 122.
           05  FILLER PIC 9(03) VALUE 094.
           05  FILLER PIC 9(03) VALUE 076.
           05  FILLER PIC 9(03) VALUE 126.
           05  FILLER PIC 9(03) VALUE 110.
           05  FILLER PIC 9(03) VALUE 111.
           05  FILLER PIC 9(03) VALUE 124.
      *    0x41..0x49: A..I -> 0xC1..0xC9 (193..201)
           05  FILLER PIC 9(03) VALUE 193.
           05  FILLER PIC 9(03) VALUE 194.
           05  FILLER PIC 9(03) VALUE 195.
           05  FILLER PIC 9(03) VALUE 196.
           05  FILLER PIC 9(03) VALUE 197.
           05  FILLER PIC 9(03) VALUE 198.
           05  FILLER PIC 9(03) VALUE 199.
           05  FILLER PIC 9(03) VALUE 200.
           05  FILLER PIC 9(03) VALUE 201.
      *    0x4A..0x52: J..R -> 0xD1..0xD9 (209..217)
           05  FILLER PIC 9(03) VALUE 209.
           05  FILLER PIC 9(03) VALUE 210.
           05  FILLER PIC 9(03) VALUE 211.
           05  FILLER PIC 9(03) VALUE 212.
           05  FILLER PIC 9(03) VALUE 213.
           05  FILLER PIC 9(03) VALUE 214.
           05  FILLER PIC 9(03) VALUE 215.
           05  FILLER PIC 9(03) VALUE 216.
           05  FILLER PIC 9(03) VALUE 217.
      *    0x53..0x5A: S..Z -> 0xE2..0xE9 (226..233)
           05  FILLER PIC 9(03) VALUE 226.
           05  FILLER PIC 9(03) VALUE 227.
           05  FILLER PIC 9(03) VALUE 228.
           05  FILLER PIC 9(03) VALUE 229.
           05  FILLER PIC 9(03) VALUE 230.
           05  FILLER PIC 9(03) VALUE 231.
           05  FILLER PIC 9(03) VALUE 232.
           05  FILLER PIC 9(03) VALUE 233.
      *    0x5B..0x60: [ \ ] ^ _ ` (CP037: BA E0 BB B0 6D 79)
           05  FILLER PIC 9(03) VALUE 186.
           05  FILLER PIC 9(03) VALUE 224.
           05  FILLER PIC 9(03) VALUE 187.
           05  FILLER PIC 9(03) VALUE 176.
           05  FILLER PIC 9(03) VALUE 109.
           05  FILLER PIC 9(03) VALUE 121.
      *    0x61..0x69: a..i -> 0x81..0x89 (129..137)
           05  FILLER PIC 9(03) VALUE 129.
           05  FILLER PIC 9(03) VALUE 130.
           05  FILLER PIC 9(03) VALUE 131.
           05  FILLER PIC 9(03) VALUE 132.
           05  FILLER PIC 9(03) VALUE 133.
           05  FILLER PIC 9(03) VALUE 134.
           05  FILLER PIC 9(03) VALUE 135.
           05  FILLER PIC 9(03) VALUE 136.
           05  FILLER PIC 9(03) VALUE 137.
      *    0x6A..0x72: j..r -> 0x91..0x99 (145..153)
           05  FILLER PIC 9(03) VALUE 145.
           05  FILLER PIC 9(03) VALUE 146.
           05  FILLER PIC 9(03) VALUE 147.
           05  FILLER PIC 9(03) VALUE 148.
           05  FILLER PIC 9(03) VALUE 149.
           05  FILLER PIC 9(03) VALUE 150.
           05  FILLER PIC 9(03) VALUE 151.
           05  FILLER PIC 9(03) VALUE 152.
           05  FILLER PIC 9(03) VALUE 153.
      *    0x73..0x7A: s..z -> 0xA2..0xA9 (162..169)
           05  FILLER PIC 9(03) VALUE 162.
           05  FILLER PIC 9(03) VALUE 163.
           05  FILLER PIC 9(03) VALUE 164.
           05  FILLER PIC 9(03) VALUE 165.
           05  FILLER PIC 9(03) VALUE 166.
           05  FILLER PIC 9(03) VALUE 167.
           05  FILLER PIC 9(03) VALUE 168.
           05  FILLER PIC 9(03) VALUE 169.
      *    0x7B..0x7E: { | } ~ (CP037: C0 4F D0 A1)
           05  FILLER PIC 9(03) VALUE 192.
           05  FILLER PIC 9(03) VALUE 079.
           05  FILLER PIC 9(03) VALUE 208.
           05  FILLER PIC 9(03) VALUE 161.
       01  WS-CP037-ARR REDEFINES WS-CP037-DATA.
           05  WS-CP037-VAL            PIC 9(03) OCCURS 95.

       LINKAGE SECTION.
       01  LK-EBCDIC-BLK.
           05  LK-EB-MODE              PIC X(04).
           05  LK-EB-LEN               PIC 9(04) COMP-5.
           05  LK-EB-IN                PIC X(256).
           05  LK-EB-IN-ARR REDEFINES LK-EB-IN.
               10  LK-EB-IN-B          USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 256.
           05  LK-EB-OUT               PIC X(256).
           05  LK-EB-OUT-ARR REDEFINES LK-EB-OUT.
               10  LK-EB-OUT-B         USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 256.
           05  LK-EB-CLEAN             PIC 9(01).
           05  LK-EB-BAD-POS           PIC 9(04) COMP-5.
           05  LK-EB-BAD-ORD           PIC 9(04) COMP-5.

       PROCEDURE DIVISION USING LK-EBCDIC-BLK.
       0000-MAIN.
           IF WS-INIT-DONE = 0
               PERFORM 9000-INIT-CP037
               MOVE 1 TO WS-INIT-DONE
           END-IF

           MOVE 1 TO LK-EB-CLEAN
           MOVE 0 TO LK-EB-BAD-POS
           MOVE 0 TO LK-EB-BAD-ORD
           MOVE SPACES TO LK-EB-OUT

           IF LK-EB-LEN > 256
               MOVE 0 TO LK-EB-CLEAN
               MOVE 257 TO LK-EB-BAD-POS
               GOBACK
           END-IF

           EVALUATE LK-EB-MODE
               WHEN "SCAN"
                   PERFORM 1000-SCAN-FRAME
               WHEN "A2E "
                   PERFORM 2000-ASCII-TO-EBCDIC
               WHEN "E2A "
                   PERFORM 3000-EBCDIC-TO-ASCII
               WHEN OTHER
                   MOVE 0 TO LK-EB-CLEAN
           END-EVALUATE

           GOBACK.

       1000-SCAN-FRAME.
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > LK-EB-LEN OR LK-EB-CLEAN = 0
               MOVE LK-EB-IN-B(WS-I) TO WS-ORD
               IF WS-ORD < 32 OR WS-ORD > 126
                   MOVE 0 TO LK-EB-CLEAN
                   MOVE WS-I TO LK-EB-BAD-POS
                   MOVE WS-ORD TO LK-EB-BAD-ORD
               ELSE
                   MOVE WS-A2E(WS-ORD + 1) TO WS-EBC
                   IF WS-EBC = 0
                       MOVE 0 TO LK-EB-CLEAN
                       MOVE WS-I TO LK-EB-BAD-POS
                       MOVE WS-ORD TO LK-EB-BAD-ORD
                   ELSE
                       MOVE WS-E2A(WS-EBC + 1) TO WS-BACK
                       IF WS-BACK NOT = WS-ORD
                           MOVE 0 TO LK-EB-CLEAN
                           MOVE WS-I TO LK-EB-BAD-POS
                           MOVE WS-ORD TO LK-EB-BAD-ORD
                       END-IF
                   END-IF
               END-IF
           END-PERFORM.

       2000-ASCII-TO-EBCDIC.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > LK-EB-LEN
               MOVE LK-EB-IN-B(WS-I) TO WS-ORD
               MOVE WS-A2E(WS-ORD + 1) TO WS-EBC
               IF WS-EBC = 0
                   MOVE 0 TO LK-EB-CLEAN
                   MOVE WS-I TO LK-EB-BAD-POS
                   MOVE WS-ORD TO LK-EB-BAD-ORD
                   MOVE 64 TO LK-EB-OUT-B(WS-I)
               ELSE
                   MOVE WS-EBC TO LK-EB-OUT-B(WS-I)
               END-IF
           END-PERFORM.

       3000-EBCDIC-TO-ASCII.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > LK-EB-LEN
               MOVE LK-EB-IN-B(WS-I) TO WS-EBC
               MOVE WS-E2A(WS-EBC + 1) TO WS-ORD
               IF WS-ORD = 0
                   MOVE 0 TO LK-EB-CLEAN
                   MOVE WS-I TO LK-EB-BAD-POS
                   MOVE WS-EBC TO LK-EB-BAD-ORD
                   MOVE 32 TO LK-EB-OUT-B(WS-I)
               ELSE
                   MOVE WS-ORD TO LK-EB-OUT-B(WS-I)
               END-IF
           END-PERFORM.

       9000-INIT-CP037.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 256
               MOVE 0 TO WS-A2E(WS-I)
               MOVE 0 TO WS-E2A(WS-I)
           END-PERFORM
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 95
               COMPUTE WS-ORD = 31 + WS-I
               MOVE WS-CP037-VAL(WS-I) TO WS-EBC
               MOVE WS-EBC TO WS-A2E(WS-ORD + 1)
               MOVE WS-ORD TO WS-E2A(WS-EBC + 1)
           END-PERFORM.
