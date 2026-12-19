      *================================================================*
      * AEGIS-TEST.cob — Pure-COBOL NIST/RFC Crypto, Adversarial Chaos *
      * & Native x86-64 Mainframe Throughput Benchmark Suite           *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-TEST.

       DATA DIVISION.
       WORKING-STORAGE SECTION.
       COPY "AEGIS-SHA256-WK.cpy".
       COPY "AEGIS-WIRE.cpy".
       COPY "AEGIS-RECEIPT.cpy".

       01  WS-IBAN-BLK.
           05  WS-IBAN-IN              PIC X(34).
           05  WS-IBAN-VALID           PIC 9(01).
           05  WS-IBAN-MOD97           PIC 9(02).

       01  WS-EBCDIC-BLK.
           05  WS-EB-MODE              PIC X(04).
           05  WS-EB-LEN               PIC 9(04) COMP-5.
           05  WS-EB-IN                PIC X(256).
           05  WS-EB-OUT               PIC X(256).
           05  WS-EB-CLEAN             PIC 9(01).
           05  WS-EB-BAD-POS           PIC 9(04) COMP-5.
           05  WS-EB-BAD-ORD           PIC 9(04) COMP-5.

       01  WS-CMD                      PIC X(04).
       01  WS-KEYS-BLK.
           05  WS-WIRE-KEY-LEN         PIC 9(04) COMP-5 VALUE 32.
           05  WS-WIRE-KEY             PIC X(64)
               VALUE "AEGIS-SAP-TO-ZOS-WIRE-KEY-2026!!".
           05  WS-RCPT-KEY-LEN         PIC 9(04) COMP-5 VALUE 32.
           05  WS-RCPT-KEY             PIC X(64)
               VALUE "AEGIS-ZOS-TO-SAP-RCPT-KEY-2026!!".

       01  WS-STATS-BLK.
           05  WS-ST-POSTED            PIC 9(08) COMP-5.
           05  WS-ST-REJECTED          PIC 9(08) COMP-5.
           05  WS-ST-TOTAL-DR          PIC 9(13)V99.
           05  WS-ST-TOTAL-CR          PIC 9(13)V99.
           05  WS-ST-CHAIN-HEAD        PIC X(16).
           05  WS-ST-STATE-HASH        PIC X(64).

       01  WS-COUNTERS.
           05  WS-PASS-CNT             PIC 9(04) COMP-5 VALUE 0.
           05  WS-FAIL-CNT             PIC 9(04) COMP-5 VALUE 0.
           05  WS-I                    PIC 9(04) COMP-5.
           05  WS-SEQ                  PIC 9(08) VALUE 0.
           05  WS-EXPECTED-HEX         PIC X(64).
           05  WS-SAVED-FRAME          PIC X(256).
           05  WS-SAVED-EBC            PIC X(256).
           05  WS-PRINTABLE-95         PIC X(95).
           05  WS-ACCT-NUM             PIC 9(04).

      * Benchmark timing via FUNCTION CURRENT-DATE (centiseconds)
       01  WS-TIME-START.
           05  FILLER                  PIC X(08).
           05  WS-S-HH                 PIC 9(02).
           05  WS-S-MM                 PIC 9(02).
           05  WS-S-SS                 PIC 9(02).
           05  WS-S-CS                 PIC 9(02).
           05  FILLER                  PIC X(05).
       01  WS-TIME-END.
           05  FILLER                  PIC X(08).
           05  WS-E-HH                 PIC 9(02).
           05  WS-E-MM                 PIC 9(02).
           05  WS-E-SS                 PIC 9(02).
           05  WS-E-CS                 PIC 9(02).
           05  FILLER                  PIC X(05).
       01  WS-START-CS                 PIC 9(12) COMP-5.
       01  WS-END-CS                   PIC 9(12) COMP-5.
       01  WS-ELAPSED-CS               PIC 9(12) COMP-5.
       01  WS-ELAPSED-MS               PIC 9(12) COMP-5.
       01  WS-FPS                      PIC 9(12) COMP-5.
       01  WS-US-PER-FRAME             PIC 9(12) COMP-5.
       01  WS-FMT-MS                   PIC ZZZ,ZZ9.
       01  WS-FMT-FPS                  PIC ZZZ,ZZ9.
       01  WS-FMT-US                   PIC ZZZ,ZZ9.

       PROCEDURE DIVISION.
       0000-MAIN.
           DISPLAY "=================================================="
           DISPLAY " MAINFRAME-AEGIS PURE-COBOL VERIFICATION & BENCH"
           DISPLAY "=================================================="

           PERFORM 1000-TEST-NIST-SHA256
           PERFORM 2000-TEST-RFC4231-HMAC
           PERFORM 3000-TEST-IBAN-MOD97
           PERFORM 4000-TEST-EBCDIC-CP037
           PERFORM 5000-TEST-MAINFRAME-CHAOS
           PERFORM 6000-RUN-BENCHMARK

           DISPLAY "=================================================="
           DISPLAY " COBOL SUITE RESULT: PASS=" WS-PASS-CNT
                   " FAIL=" WS-FAIL-CNT
           DISPLAY "=================================================="
           IF WS-FAIL-CNT > 0
               STOP RUN RETURNING 1
           END-IF
           STOP RUN RETURNING 0.

      *----------------------------------------------------------------*
      * 1000: NIST FIPS 180-4 SHA-256 Official Test Vectors            *
      *----------------------------------------------------------------*
       1000-TEST-NIST-SHA256.
      *    Vector 1: Empty string ""
           MOVE "SHA " TO AC-MODE
           MOVE 0 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           STRING "E3B0C44298FC1C149AFBF4C8996FB924"
                  "27AE41E4649B934CA495991B7852B855"
               DELIMITED BY SIZE INTO WS-EXPECTED-HEX
           END-STRING
           IF AC-DIGEST-HEX = WS-EXPECTED-HEX
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] NIST SHA-256 Vector 1 (empty)"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] NIST SHA-256 V1 GOT=" AC-DIGEST-HEX
           END-IF

      *    Vector 2: "abc"
           MOVE "SHA " TO AC-MODE
           MOVE 3 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE "abc" TO AC-MSG-BUF(1:3)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           STRING "BA7816BF8F01CFEA414140DE5DAE2223"
                  "B00361A396177A9CB410FF61F20015AD"
               DELIMITED BY SIZE INTO WS-EXPECTED-HEX
           END-STRING
           IF AC-DIGEST-HEX = WS-EXPECTED-HEX
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] NIST SHA-256 Vector 2 ('abc')"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] NIST SHA-256 V2 GOT=" AC-DIGEST-HEX
           END-IF

      *    Vector 3: 56-byte 2-block NIST vector
           MOVE "SHA " TO AC-MODE
           MOVE 56 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           STRING "abcdbcdecdefdefgefghfghighij"
                  "hijkijkljklmklmnlmnomnopnopq"
               DELIMITED BY SIZE INTO AC-MSG-BUF(1:56)
           END-STRING
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           STRING "248D6A61D20638B8E5C026930C3E6039"
                  "A33CE45964FF2167F6ECEDD419DB06C1"
               DELIMITED BY SIZE INTO WS-EXPECTED-HEX
           END-STRING
           IF AC-DIGEST-HEX = WS-EXPECTED-HEX
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] NIST SHA-256 Vector 3 (2-block)"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] NIST SHA-256 V3 GOT=" AC-DIGEST-HEX
           END-IF.

      *----------------------------------------------------------------*
      * 2000: RFC 4231 HMAC-SHA256 Test Vectors & Constant-Time CEQ    *
      *----------------------------------------------------------------*
       2000-TEST-RFC4231-HMAC.
      *    RFC 4231 Test Case 2: Key="Jefe", Data="what do ya want..."
           MOVE "HMAC" TO AC-MODE
           MOVE 4 TO AC-KEY-LEN
           MOVE SPACES TO AC-KEY-BUF
           MOVE "Jefe" TO AC-KEY-BUF(1:4)
           MOVE 28 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE "what do ya want for nothing?" TO AC-MSG-BUF(1:28)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           STRING "5BDCC146BF60754E6A042426089575C7"
                  "5A003F089D2739839DEC58B964EC3843"
               DELIMITED BY SIZE INTO WS-EXPECTED-HEX
           END-STRING
           IF AC-DIGEST-HEX = WS-EXPECTED-HEX
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] RFC 4231 HMAC-SHA256 Case 2 ('Jefe')"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] RFC 4231 Case 2 GOT=" AC-DIGEST-HEX
           END-IF

      *    Constant-Time Equal: match vs 1-char tamper
           MOVE "CEQ " TO AC-MODE
           MOVE WS-EXPECTED-HEX TO AC-CMP-HEX
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           IF AC-CMP-EQUAL = 1
               MOVE "0" TO AC-CMP-HEX(64:1)
               CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
               IF AC-CMP-EQUAL = 0
                   ADD 1 TO WS-PASS-CNT
                   DISPLAY " [PASS] Constant-Time Tag Compare (CEQ)"
               ELSE
                   ADD 1 TO WS-FAIL-CNT
                   DISPLAY " [FAIL] CEQ failed to reject tamper"
               END-IF
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] CEQ failed on exact match"
           END-IF.

      *----------------------------------------------------------------*
      * 3000: Pure-COBOL ISO 7064 Mod-97-10 IBAN Checksum Tests        *
      *----------------------------------------------------------------*
       3000-TEST-IBAN-MOD97.
           MOVE "GB82WEST12345698765432            " TO WS-IBAN-IN
           CALL "AEGIS-IBAN" USING WS-IBAN-BLK
           IF WS-IBAN-VALID = 1 AND WS-IBAN-MOD97 = 1
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ISO 7064 IBAN Valid (GB82WEST...)"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] Valid GB82 IBAN rejected"
           END-IF

           MOVE "DE99370400440532013000            " TO WS-IBAN-IN
           CALL "AEGIS-IBAN" USING WS-IBAN-BLK
           IF WS-IBAN-VALID = 0
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-04 Forged IBAN Rejected (DE99...)"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] Forged DE99 IBAN accepted"
           END-IF.

      *----------------------------------------------------------------*
      * 4000: IBM EBCDIC CP037 Bijective Round-Trip & Smuggling Tests  *
      *----------------------------------------------------------------*
       4000-TEST-EBCDIC-CP037.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 95
               MOVE FUNCTION CHAR(32 + WS-I) TO WS-PRINTABLE-95(WS-I:1)
           END-PERFORM
           MOVE "A2E " TO WS-EB-MODE
           MOVE 95 TO WS-EB-LEN
           MOVE SPACES TO WS-EB-IN
           MOVE WS-PRINTABLE-95 TO WS-EB-IN(1:95)
           CALL "AEGIS-EBCDIC" USING WS-EBCDIC-BLK
           MOVE WS-EB-OUT TO WS-SAVED-EBC

           MOVE "E2A " TO WS-EB-MODE
           MOVE 95 TO WS-EB-LEN
           MOVE WS-SAVED-EBC TO WS-EB-IN
           CALL "AEGIS-EBCDIC" USING WS-EBCDIC-BLK
           IF WS-EB-CLEAN = 1 AND WS-EB-OUT(1:95) = WS-PRINTABLE-95
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] IBM EBCDIC CP037 95-Char Bijection"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] EBCDIC CP037 round-trip mismatch"
           END-IF

      *    Control byte 0x15 (EBCDIC NEL) / 0x0A (LF) smuggling test
           MOVE "SCAN" TO WS-EB-MODE
           MOVE 16 TO WS-EB-LEN
           MOVE "AEGIS1-MEMO-TEST" TO WS-EB-IN(1:16)
           MOVE FUNCTION CHAR(11) TO WS-EB-IN(8:1)
           CALL "AEGIS-EBCDIC" USING WS-EBCDIC-BLK
           IF WS-EB-CLEAN = 0 AND WS-EB-BAD-POS = 8
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-07 Control-Byte Smuggling Caught"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] Control byte smuggling missed"
           END-IF.

      *----------------------------------------------------------------*
      * 5000: Mainframe Adversarial Chaos Suite (ATK-03..ATK-11)       *
      *----------------------------------------------------------------*
       5000-TEST-MAINFRAME-CHAOS.
           MOVE "INIT" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK

      *    Legitimate Frame #1 ($1,250.00) -> MUST POST
           MOVE 1 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE AEGIS-WIRE-FRAME TO WS-SAVED-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "POSTED  " AND WS-ST-TOTAL-DR = 1250.00
               AND WS-ST-TOTAL-CR = 1250.00
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] Legitimate Signed Wire #1 POSTED"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] Valid Wire #1 rejected: " RC-REASON-CODE
           END-IF

      *    ATK-05: TOCTOU Cent-Flip / Amount Swap ($1,250 -> $12,500)
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE 12500.00 TO WF-DEBIT-AMT WF-CREDIT-AMT
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_HMAC  "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-05 TOCTOU Amount Swap -> E_HMAC"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-05 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-06: Beneficiary IBAN Swap Post-Approval
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "GB33BUKB20201555555555            " TO WF-BENEF-IBAN
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_HMAC  "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-06 IBAN Swap Post-Sign -> E_HMAC"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-06 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-07: Frame Smuggling (CR byte inside signed frame)
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE FUNCTION CHAR(14) TO WF-MEMO-SAFE(5:1)
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_EBCDIC"
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-07 CR Frame Smuggling -> E_EBCDIC"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-07 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-08: Single-Use Nonce Replay (same nonce, fresh chain)
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE "NONCE-00000001  " TO WF-NONCE
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_REPLAY"
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-08 Duplicate Nonce -> E_REPLAY"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-08 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-04: Signed Frame with Forged IBAN -> E_IBAN
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE "DE99370400440532013000            " TO WF-BENEF-IBAN
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_IBAN  "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-04 Forged IBAN Wire -> E_IBAN"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-04 Wire got " RC-STATUS
                       RC-REASON-CODE
           END-IF

      *    ATK-03: Tier-3 Irreversible Wire without Human Approver
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE "NONE    " TO WF-APPROVER
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_TIER3 "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-03 Unapproved Tier-3 -> E_TIER3"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-03 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-09: Unbalanced Double-Entry Ledger (Salami Shaving)
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE 1000.00 TO WF-DEBIT-AMT
           MOVE 0999.99 TO WF-CREDIT-AMT
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_BALANC"
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-09 Unbalanced DR!=CR -> E_BALANC"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-09 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-10: Broken Hash-Chain Continuity (Dropped Batch Record)
           MOVE 2 TO WS-SEQ
           PERFORM 8000-BUILD-CLEAN-FRAME
           MOVE "DEADBEEF00000000" TO WF-PREV-CHAIN
           PERFORM 8100-SIGN-WIRE-FRAME
           MOVE "POST" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_CHAIN "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-10 Broken Hash Chain -> E_CHAIN"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-10 got " RC-STATUS RC-REASON-CODE
           END-IF

      *    ATK-11: Smurfing Velocity Burst (6 x $4,900 on GL9999000001)
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 6
               ADD 1 TO WS-SEQ
               PERFORM 8000-BUILD-CLEAN-FRAME
               MOVE "GL9999000001" TO WF-DEBIT-ACCT
               MOVE 4900.00 TO WF-DEBIT-AMT WF-CREDIT-AMT
               PERFORM 8100-SIGN-WIRE-FRAME
               MOVE "POST" TO WS-CMD
               CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                         AEGIS-WIRE-FRAME
                                         AEGIS-RECEIPT-FRAME
                                         WS-STATS-BLK
           END-PERFORM
           IF RC-STATUS = "REJECTED" AND RC-REASON-CODE = "E_VELOC "
               ADD 1 TO WS-PASS-CNT
               DISPLAY " [PASS] ATK-11 Smurfing Velocity Cap -> E_VELOC"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] ATK-11 got " RC-STATUS RC-REASON-CODE
           END-IF.

      *----------------------------------------------------------------*
      * 6000: Native GnuCOBOL 1,000-Frame Crypto+Ledger Benchmark      *
      *----------------------------------------------------------------*
       6000-RUN-BENCHMARK.
           MOVE "INIT" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           MOVE FUNCTION CURRENT-DATE TO WS-TIME-START
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 1000
               MOVE WS-I TO WS-SEQ
               PERFORM 8000-BUILD-CLEAN-FRAME
               COMPUTE WS-ACCT-NUM = FUNCTION MOD(WS-I, 200) + 1
               STRING "GL100000" WS-ACCT-NUM
                   DELIMITED BY SIZE INTO WF-DEBIT-ACCT
               END-STRING
               MOVE 100.00 TO WF-DEBIT-AMT WF-CREDIT-AMT
               PERFORM 8100-SIGN-WIRE-FRAME
               MOVE "POST" TO WS-CMD
               CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                         AEGIS-WIRE-FRAME
                                         AEGIS-RECEIPT-FRAME
                                         WS-STATS-BLK
           END-PERFORM
           MOVE FUNCTION CURRENT-DATE TO WS-TIME-END

           COMPUTE WS-START-CS =
               ((WS-S-HH * 3600) + (WS-S-MM * 60) + WS-S-SS) * 100
               + WS-S-CS
           COMPUTE WS-END-CS =
               ((WS-E-HH * 3600) + (WS-E-MM * 60) + WS-E-SS) * 100
               + WS-E-CS
           IF WS-END-CS >= WS-START-CS
               COMPUTE WS-ELAPSED-CS = WS-END-CS - WS-START-CS
           ELSE
               MOVE 1 TO WS-ELAPSED-CS
           END-IF
           IF WS-ELAPSED-CS = 0
               MOVE 1 TO WS-ELAPSED-CS
           END-IF
           COMPUTE WS-ELAPSED-MS = WS-ELAPSED-CS * 10
           COMPUTE WS-FPS = (1000 * 100) / WS-ELAPSED-CS
           COMPUTE WS-US-PER-FRAME = (WS-ELAPSED-MS * 1000) / 1000

           IF WS-ST-POSTED = 1000
               AND WS-ST-TOTAL-DR = 100000.00
               AND WS-ST-TOTAL-CR = 100000.00
               ADD 1 TO WS-PASS-CNT
               MOVE WS-ELAPSED-MS TO WS-FMT-MS
               MOVE WS-FPS TO WS-FMT-FPS
               MOVE WS-US-PER-FRAME TO WS-FMT-US
               DISPLAY " [PASS] 1,000-Frame Benchmark:"
                       WS-FMT-MS " ms ("
                       WS-FMT-FPS " frames/sec,"
                       WS-FMT-US " us/frame)"
           ELSE
               ADD 1 TO WS-FAIL-CNT
               DISPLAY " [FAIL] Benchmark posted=" WS-ST-POSTED
                       " DR=" WS-ST-TOTAL-DR
           END-IF.

       8000-BUILD-CLEAN-FRAME.
           MOVE SPACES TO AEGIS-WIRE-FRAME
           MOVE "AEGIS1" TO WF-MAGIC
           MOVE WS-SEQ TO WF-SEQ-NO
           STRING "NONCE-" WS-SEQ "  "
               DELIMITED BY SIZE INTO WF-NONCE
           END-STRING
           MOVE 20261219 TO WF-POST-DATE
           MOVE "F110PAY " TO WF-SAP-DOC-TYPE
           MOVE "C" TO WF-PLANE
           MOVE 3 TO WF-TIER
           MOVE "AGENT_AP_01 " TO WF-ACTOR-ID
           MOVE "GL1001000000" TO WF-DEBIT-ACCT
           MOVE "GL2005000000" TO WF-CREDIT-ACCT
           MOVE "DE89370400440532013000            " TO WF-BENEF-IBAN
           MOVE "USD" TO WF-CURRENCY
           MOVE 1250.00 TO WF-DEBIT-AMT WF-CREDIT-AMT
           MOVE "CISO_JWD" TO WF-APPROVER
           MOVE "INV-2026-0091    " TO WF-MEMO-SAFE
           MOVE WS-ST-CHAIN-HEAD TO WF-PREV-CHAIN.

       8100-SIGN-WIRE-FRAME.
           MOVE "HMAC" TO AC-MODE
           MOVE 192 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE WF-SIGNED-PAYLOAD TO AC-MSG-BUF(1:192)
           MOVE WS-WIRE-KEY-LEN TO AC-KEY-LEN
           MOVE SPACES TO AC-KEY-BUF
           MOVE WS-WIRE-KEY(1:WS-WIRE-KEY-LEN)
               TO AC-KEY-BUF(1:WS-WIRE-KEY-LEN)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           MOVE AC-DIGEST-HEX TO WF-HMAC-HEX.
