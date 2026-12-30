      *================================================================*
      * AEGIS-LEDGER.cob — Pure-COBOL Zero-Trust Settlement Engine     *
      * Enforces 9 Deterministic Mainframe Security Gates:             *
      *   1. EBCDIC CP037 / Control-Byte Frame-Smuggling Scan          *
      *   2. Fixed-Width Protocol Magic & Numeric Field Validation     *
      *   3. Pure-COBOL RFC 2104 HMAC-SHA256 Constant-Time Verify      *
      *   4. SHA-256 Hash-Chain Continuity & Monotonic Sequence Guard  *
      *   5. Single-Use Nonce Replay Firewall (O(1) 2048-slot table)   *
      *   6. Four-Plane Taint, Tier-3 HITL & Four-Eyes Mandate         *
      *   7. Exact COMP-3 Double-Entry Conservation (DR == CR)         *
      *   8. Independent Pure-COBOL ISO 7064 Mod-97-10 IBAN Verify     *
      *   9. Per-Account Daily COMP-3 Velocity Circuit Breaker ($25K)  *
      * Supports HMAC-Authenticated Monotonic Checkpoints (SHDR/LOAD). *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-LEDGER.

       DATA DIVISION.
       WORKING-STORAGE SECTION.
       COPY "AEGIS-SHA256-WK.cpy".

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

       01  WS-LEDGER-INIT              PIC 9(01) VALUE 0.
       01  WS-HI16-TBL.
           05  WS-HI16                 PIC 9(04) COMP-5 OCCURS 256.

      * Persistent Mainframe General Ledger State (COMP-3 Packed Dec)
       01  WS-LEDGER-STATE.
           05  WS-GL-TOTAL-DR          PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-GL-TOTAL-CR          PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-SAVE-DR              PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-SAVE-CR              PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-DAILY-CAP            PIC S9(13)V99 COMP-3
                                       VALUE 25000.00.
           05  WS-LAST-SEQ             PIC 9(08) VALUE 0.
           05  WS-EPOCH-ID             PIC 9(08) VALUE 0.
           05  WS-CHAIN-HEAD           PIC X(16)
                                       VALUE "0000000000000000".
           05  WS-STATE-HASH           PIC X(64) VALUE ALL "0".
           05  WS-POSTED-CNT           PIC 9(08) COMP-5 VALUE 0.
           05  WS-REJECT-CNT           PIC 9(08) COMP-5 VALUE 0.

       01  WS-NONCE-STORE.
           05  WS-NONCE-COUNT          PIC 9(04) COMP-5 VALUE 0.
           05  WS-NONCE-ITEM           PIC X(16) OCCURS 2048.
       01  WS-NONCE-HASH-TBL.
           05  WS-NONCE-HT             PIC 9(04) COMP-5 OCCURS 4096.

       01  WS-VELOCITY-STORE.
           05  WS-ACCT-COUNT           PIC 9(04) COMP-5 VALUE 0.
           05  WS-ACCT-ENTRY           OCCURS 256.
               10  WS-V-ACCT           PIC X(12).
               10  WS-V-TOTAL          PIC S9(13)V99 COMP-3.

       01  WS-CKPT-STATE.
           05  WS-LOAD-ACTIVE          PIC 9(01) VALUE 0.
           05  WS-EXP-NONCES           PIC 9(04) COMP-5 VALUE 0.
           05  WS-EXP-ACCTS            PIC 9(04) COMP-5 VALUE 0.
           05  WS-EXP-NCHUNK           PIC 9(04) COMP-5 VALUE 0.
           05  WS-EXP-VCHUNK           PIC 9(04) COMP-5 VALUE 0.
           05  WS-SAVE-NON-POS         PIC 9(04) COMP-5 VALUE 1.
           05  WS-SAVE-NON-CHK         PIC 9(04) COMP-5 VALUE 0.
           05  WS-SAVE-VEL-POS         PIC 9(04) COMP-5 VALUE 1.
           05  WS-SAVE-VEL-CHK         PIC 9(04) COMP-5 VALUE 0.

       01  WS-CKPT-HDR-REC.
           05  CH-PAYLOAD.
               10  CH-MAGIC            PIC X(06).
               10  CH-EPOCH            PIC 9(08).
               10  CH-LAST-SEQ         PIC 9(08).
               10  CH-POSTED           PIC 9(08).
               10  CH-REJECTED         PIC 9(08).
               10  CH-TOTAL-DR         PIC 9(13)V99.
               10  CH-TOTAL-CR         PIC 9(13)V99.
               10  CH-NONCE-CNT        PIC 9(04).
               10  CH-ACCT-CNT         PIC 9(04).
               10  CH-CHAIN-HEAD       PIC X(16).
               10  CH-STATE-HASH       PIC X(64).
               10  CH-PAD              PIC X(36).
           05  CH-HMAC                 PIC X(64).

       01  WS-CKPT-NON-REC.
           05  CN-PAYLOAD.
               10  CN-MAGIC            PIC X(06).
               10  CN-EPOCH            PIC 9(08).
               10  CN-CHUNK            PIC 9(04).
               10  CN-COUNT            PIC 9(02).
               10  CN-ITEM             PIC X(16) OCCURS 10.
               10  CN-HASH-TAG         PIC X(12).
           05  CN-HMAC                 PIC X(64).

       01  WS-CKPT-VEL-REC.
           05  CV-PAYLOAD.
               10  CV-MAGIC            PIC X(06).
               10  CV-EPOCH            PIC 9(08).
               10  CV-CHUNK            PIC 9(04).
               10  CV-COUNT            PIC 9(02).
               10  CV-ENTRY            OCCURS 5.
                   15  CV-ACCT         PIC X(12).
                   15  CV-TOTAL        PIC 9(13)V99.
               10  CV-HASH-TAG         PIC X(37).
           05  CV-HMAC                 PIC X(64).

       01  WS-SCRATCH.
           05  WS-I                    PIC 9(04) COMP-5.
           05  WS-J                    PIC 9(04) COMP-5.
           05  WS-K                    PIC 9(04) COMP-5.
           05  WS-FOUND                PIC 9(01).
           05  WS-OVF-FLAG             PIC 9(01).
           05  WS-ACCT-IDX             PIC 9(04) COMP-5.
           05  WS-PROJ-TOTAL           PIC S9(13)V99 COMP-3.
           05  WS-REASON               PIC X(08).
           05  WS-STATUS               PIC X(08).
           05  WS-FRAME-HASH           PIC X(64).
           05  WS-DEBIT-NUM            PIC S9(13)V99 COMP-3.
           05  WS-CREDIT-NUM           PIC S9(13)V99 COMP-3.
           05  WS-SEQ-NUM              PIC 9(08).
           05  WS-TIER-NUM             PIC 9(01).
           05  WS-PD-YYYY              PIC 9(04).
           05  WS-PD-MM                PIC 9(02).
           05  WS-PD-DD                PIC 9(02).
           05  WS-CCY-BUF              PIC X(03).
           05  WS-CCY-ARR REDEFINES WS-CCY-BUF.
               10  WS-CCY-B            USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 3.
           05  WS-HEX16-BUF            PIC X(16).
           05  WS-HEX16-ARR REDEFINES WS-HEX16-BUF.
               10  WS-HEX16-B          USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 16.
           05  WS-HASH-KEY             PIC X(16).
           05  WS-HASH-KEY-W REDEFINES WS-HASH-KEY.
               10  WS-HK-W             USAGE BINARY-LONG UNSIGNED
                                       OCCURS 4.
           05  WS-HVAL                 USAGE BINARY-LONG UNSIGNED.
           05  WS-HVAL-B REDEFINES WS-HVAL.
               10  WS-HV-B1            USAGE BINARY-CHAR UNSIGNED.
               10  WS-HV-B2            USAGE BINARY-CHAR UNSIGNED.
               10  WS-HV-B3            USAGE BINARY-CHAR UNSIGNED.
               10  WS-HV-B4            USAGE BINARY-CHAR UNSIGNED.
           05  WS-B-LO                 USAGE BINARY-CHAR UNSIGNED.
           05  WS-B-HI                 USAGE BINARY-CHAR UNSIGNED.
           05  WS-SLOT                 PIC 9(04) COMP-5.
           05  WS-PROBES               PIC 9(04) COMP-5.
           05  WS-HT-IDX               PIC 9(04) COMP-5.
           05  WS-NORM-IN              PIC X(16).
           05  WS-NORM-IN-ARR REDEFINES WS-NORM-IN.
               10  WS-NI-B             USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 16.
           05  WS-NORM-LEN             PIC 9(04) COMP-5.
           05  WS-NORM-OUT             PIC X(16).
           05  WS-NORM-OUT-ARR REDEFINES WS-NORM-OUT.
               10  WS-NO-B             USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 16.
           05  WS-NORM-POS             PIC 9(04) COMP-5.
           05  WS-NORM-ORD             USAGE BINARY-CHAR UNSIGNED.
           05  WS-APPR-NORM            PIC X(12).
           05  WS-ACTOR-NORM           PIC X(12).
           05  WS-DR-NORM              PIC X(12).
           05  WS-CR-NORM              PIC X(12).
           05  WS-NONCE-NORM           PIC X(16).
           05  WS-CK-CNT               PIC 9(04) COMP-5.
           05  WS-CK-AMT               PIC S9(13)V99 COMP-3.
           05  WS-CK-OK                PIC 9(01).
           05  WS-TMP-Q                PIC 9(04) COMP-5.
           05  WS-TMP-R                PIC 9(04) COMP-5.

       LINKAGE SECTION.
       01  LK-LEDGER-CMD               PIC X(04).
       01  LK-KEYS-BLK.
           05  LK-WIRE-KEY-LEN         PIC 9(04) COMP-5.
           05  LK-WIRE-KEY             PIC X(64).
           05  LK-RCPT-KEY-LEN         PIC 9(04) COMP-5.
           05  LK-RCPT-KEY             PIC X(64).
       COPY "AEGIS-WIRE.cpy".
       COPY "AEGIS-RECEIPT.cpy".
       01  LK-STATS-BLK.
           05  LK-ST-POSTED            PIC 9(08) COMP-5.
           05  LK-ST-REJECTED          PIC 9(08) COMP-5.
           05  LK-ST-TOTAL-DR          PIC 9(13)V99.
           05  LK-ST-TOTAL-CR          PIC 9(13)V99.
           05  LK-ST-CHAIN-HEAD        PIC X(16).
           05  LK-ST-STATE-HASH        PIC X(64).

       PROCEDURE DIVISION USING LK-LEDGER-CMD
                                LK-KEYS-BLK
                                AEGIS-WIRE-FRAME
                                AEGIS-RECEIPT-FRAME
                                LK-STATS-BLK.
       0000-MAIN.
           IF WS-LEDGER-INIT = 0
               PERFORM VARYING WS-I FROM 0 BY 1 UNTIL WS-I > 255
                   DIVIDE WS-I BY 16 GIVING WS-TMP-Q
                       REMAINDER WS-TMP-R
                   MULTIPLY WS-TMP-R BY 256
                       GIVING WS-HI16(WS-I + 1)
               END-PERFORM
               MOVE 1 TO WS-LEDGER-INIT
           END-IF
           EVALUATE LK-LEDGER-CMD
               WHEN "INIT"
                   PERFORM 1000-RESET-LEDGER
               WHEN "POST"
                   PERFORM 2000-PROCESS-FRAME
               WHEN "STAT"
                   PERFORM 8000-EXPORT-STATS
               WHEN "SHDR"
                   PERFORM 3100-CKPT-SAVE-HDR
               WHEN "SNON"
                   PERFORM 3200-CKPT-SAVE-NONCE
               WHEN "SVEL"
                   PERFORM 3300-CKPT-SAVE-VELOC
               WHEN "LOAD"
                   PERFORM 3400-CKPT-LOAD-REC
               WHEN "LFIN"
                   PERFORM 3800-CKPT-LOAD-FIN
               WHEN OTHER
                   MOVE SPACES TO AEGIS-RECEIPT-FRAME
                   MOVE "RCPT01" TO RC-MAGIC
                   MOVE 0 TO RC-SEQ-NO RC-POSTED-AMT
                             RC-LEDGER-DR RC-LEDGER-CR
                   MOVE "REJECTED" TO RC-STATUS
                   MOVE "E_CMD   " TO RC-REASON-CODE
                   MOVE ALL "0" TO RC-HMAC-HEX
           END-EVALUATE
           GOBACK.

       1000-RESET-LEDGER.
           MOVE 0 TO WS-GL-TOTAL-DR WS-GL-TOTAL-CR
                     WS-LAST-SEQ WS-EPOCH-ID
                     WS-POSTED-CNT WS-REJECT-CNT
                     WS-NONCE-COUNT WS-ACCT-COUNT
                     WS-LOAD-ACTIVE WS-EXP-NONCES WS-EXP-ACCTS
                     WS-EXP-NCHUNK WS-EXP-VCHUNK
                     WS-SAVE-NON-CHK WS-SAVE-VEL-CHK
           MOVE 1 TO WS-SAVE-NON-POS WS-SAVE-VEL-POS
           MOVE "0000000000000000" TO WS-CHAIN-HEAD
           MOVE ALL "0" TO WS-STATE-HASH
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 4096
               MOVE 0 TO WS-NONCE-HT(WS-I)
           END-PERFORM
           PERFORM 8000-EXPORT-STATS.

       2000-PROCESS-FRAME.
           MOVE "REJECTED" TO WS-STATUS
           MOVE "OK_0000 " TO WS-REASON
           MOVE 0 TO WS-DEBIT-NUM WS-CREDIT-NUM WS-SEQ-NUM WS-TIER-NUM
           MOVE 0 TO WS-EB-CLEAN

      *    PRE-GATE: Reject incomplete checkpoint load or invalid keys
           IF WS-LOAD-ACTIVE = 1
               MOVE "E_CKPT  " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           IF LK-WIRE-KEY-LEN = 0 OR LK-WIRE-KEY-LEN > 64
               OR LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               ADD 1 TO WS-REJECT-CNT
               MOVE SPACES TO AEGIS-RECEIPT-FRAME
               MOVE "RCPT01" TO RC-MAGIC
               MOVE 0 TO RC-SEQ-NO RC-POSTED-AMT
               MOVE WS-GL-TOTAL-DR TO RC-LEDGER-DR
               MOVE WS-GL-TOTAL-CR TO RC-LEDGER-CR
               MOVE "REJECTED" TO RC-STATUS
               MOVE "E_KEY   " TO RC-REASON-CODE
               MOVE WS-CHAIN-HEAD TO RC-CHAIN-HEAD
               MOVE ALL "0" TO RC-HMAC-HEX
               PERFORM 8000-EXPORT-STATS
               EXIT PARAGRAPH
           END-IF

      *    GATE 1: EBCDIC CP037 & Control-Byte Frame-Smuggling Scan
           MOVE "SCAN" TO WS-EB-MODE
           MOVE 256 TO WS-EB-LEN
           MOVE AEGIS-WIRE-FRAME TO WS-EB-IN
           CALL "AEGIS-EBCDIC" USING WS-EBCDIC-BLK
           IF WS-EB-CLEAN = 0
               MOVE "E_EBCDIC" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 2: Protocol Magic, Calendar, Currency & Numeric Checks
           IF WF-MAGIC NOT = "AEGIS1"
               OR WF-SEQ-NO NOT NUMERIC
               OR WF-POST-DATE NOT NUMERIC
               OR WF-SAP-DOC-TYPE = SPACES
               OR WF-TIER NOT NUMERIC
               OR WF-DEBIT-AMT NOT NUMERIC
               OR WF-CREDIT-AMT NOT NUMERIC
               MOVE "E_MAGIC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE WF-POST-DATE(1:4) TO WS-PD-YYYY
           MOVE WF-POST-DATE(5:2) TO WS-PD-MM
           MOVE WF-POST-DATE(7:2) TO WS-PD-DD
           IF WS-PD-YYYY < 1970
               OR WS-PD-MM < 1 OR WS-PD-MM > 12
               OR WS-PD-DD < 1 OR WS-PD-DD > 31
               MOVE "E_MAGIC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE WF-CURRENCY TO WS-CCY-BUF
           IF WS-CCY-B(1) < 65 OR WS-CCY-B(1) > 90
               OR WS-CCY-B(2) < 65 OR WS-CCY-B(2) > 90
               OR WS-CCY-B(3) < 65 OR WS-CCY-B(3) > 90
               MOVE "E_MAGIC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE WF-PREV-CHAIN TO WS-HEX16-BUF
           MOVE 1 TO WS-CK-OK
           PERFORM VARYING WS-K FROM 1 BY 1 UNTIL WS-K > 16
               IF NOT ((WS-HEX16-B(WS-K) >= 48
                        AND WS-HEX16-B(WS-K) <= 57)
                   OR  (WS-HEX16-B(WS-K) >= 65
                        AND WS-HEX16-B(WS-K) <= 70))
                   MOVE 0 TO WS-CK-OK
               END-IF
           END-PERFORM
           IF WS-CK-OK = 0
               MOVE "E_MAGIC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE WF-SEQ-NO TO WS-SEQ-NUM
           MOVE WF-TIER TO WS-TIER-NUM
           MOVE WF-DEBIT-AMT TO WS-DEBIT-NUM
           MOVE WF-CREDIT-AMT TO WS-CREDIT-NUM

      *    GATE 3: Pure-COBOL RFC 2104 HMAC-SHA256 Constant-Time Verify
           MOVE "HMAC" TO AC-MODE
           MOVE 192 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE WF-SIGNED-PAYLOAD TO AC-MSG-BUF(1:192)
           MOVE LK-WIRE-KEY-LEN TO AC-KEY-LEN
           MOVE SPACES TO AC-KEY-BUF
           MOVE LK-WIRE-KEY(1:LK-WIRE-KEY-LEN)
               TO AC-KEY-BUF(1:LK-WIRE-KEY-LEN)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK

           MOVE "CEQ " TO AC-MODE
           MOVE WF-HMAC-HEX TO AC-CMP-HEX
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           IF AC-CMP-EQUAL NOT = 1
               MOVE "E_HMAC  " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 4: SHA-256 Hash-Chain Continuity & Monotonic Sequence
           IF WF-PREV-CHAIN NOT = WS-CHAIN-HEAD
               OR WS-SEQ-NUM <= WS-LAST-SEQ
               MOVE "E_CHAIN " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 5: Single-Use Nonce Replay Firewall (Canonical + O(1))
           MOVE WF-NONCE TO WS-NORM-IN
           MOVE 16 TO WS-NORM-LEN
           PERFORM 6100-NORM-ID
           MOVE WS-NORM-OUT TO WS-NONCE-NORM
           IF WS-NONCE-NORM = SPACES OR WS-NONCE-COUNT >= 2048
               MOVE "E_REPLAY" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF
           MOVE WS-NONCE-NORM TO WS-HASH-KEY
           PERFORM 6000-LOOKUP-NONCE
           IF WS-FOUND = 1
               MOVE "E_REPLAY" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 6: Four-Plane Taint, Tier-3 HITL & Four-Eyes Mandate
           IF NOT (WF-PLANE = "C" OR WF-PLANE = "X"
               OR WF-PLANE = "E" OR WF-PLANE = "M")
               OR WS-TIER-NUM > 3
               MOVE "E_TIER3 " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE SPACES TO WS-NORM-IN
           MOVE WF-APPROVER TO WS-NORM-IN(1:8)
           MOVE 8 TO WS-NORM-LEN
           PERFORM 6100-NORM-ID
           MOVE WS-NORM-OUT(1:12) TO WS-APPR-NORM

           MOVE SPACES TO WS-NORM-IN
           MOVE WF-ACTOR-ID TO WS-NORM-IN(1:12)
           MOVE 12 TO WS-NORM-LEN
           PERFORM 6100-NORM-ID
           MOVE WS-NORM-OUT(1:12) TO WS-ACTOR-NORM

           IF WS-ACTOR-NORM = SPACES
               OR (WS-TIER-NUM >= 3
                   AND (WS-APPR-NORM = "NONE        "
                        OR WS-APPR-NORM = SPACES))
               OR ((WF-PLANE = "X" OR WF-PLANE = "M")
                   AND WS-TIER-NUM >= 2
                   AND (WS-APPR-NORM = "NONE        "
                        OR WS-APPR-NORM = SPACES))
               OR (WS-APPR-NORM NOT = SPACES
                   AND WS-APPR-NORM NOT = "NONE        "
                   AND WS-APPR-NORM = WS-ACTOR-NORM)
               MOVE "E_TIER3 " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 7: Exact COMP-3 Double-Entry Conservation Invariant
           MOVE SPACES TO WS-NORM-IN
           MOVE WF-DEBIT-ACCT TO WS-NORM-IN(1:12)
           MOVE 12 TO WS-NORM-LEN
           PERFORM 6100-NORM-ID
           MOVE WS-NORM-OUT(1:12) TO WS-DR-NORM

           MOVE SPACES TO WS-NORM-IN
           MOVE WF-CREDIT-ACCT TO WS-NORM-IN(1:12)
           MOVE 12 TO WS-NORM-LEN
           PERFORM 6100-NORM-ID
           MOVE WS-NORM-OUT(1:12) TO WS-CR-NORM

           IF WS-DEBIT-NUM NOT = WS-CREDIT-NUM
               OR WS-DEBIT-NUM <= 0
               OR WS-DR-NORM = SPACES
               OR WS-CR-NORM = SPACES
               OR WS-DR-NORM = WS-CR-NORM
               MOVE "E_BALANC" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 8: Independent Pure-COBOL ISO 7064 Mod-97-10 IBAN Check
           MOVE WF-BENEF-IBAN TO WS-IBAN-IN
           CALL "AEGIS-IBAN" USING WS-IBAN-BLK
           IF WS-IBAN-VALID NOT = 1
               MOVE "E_IBAN  " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 9: Per-Account Daily COMP-3 Velocity Circuit Breaker
           IF WS-DEBIT-NUM > WS-DAILY-CAP
               MOVE "E_VELOC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           MOVE 0 TO WS-ACCT-IDX
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > WS-ACCT-COUNT OR WS-ACCT-IDX > 0
               IF WS-V-ACCT(WS-I) = WS-DR-NORM
                   MOVE WS-I TO WS-ACCT-IDX
               END-IF
           END-PERFORM

           IF WS-ACCT-IDX = 0 AND WS-ACCT-COUNT >= 256
               MOVE "E_VELOC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

           IF WS-ACCT-IDX > 0
               COMPUTE WS-PROJ-TOTAL =
                   WS-V-TOTAL(WS-ACCT-IDX) + WS-DEBIT-NUM
                   ON SIZE ERROR
                       MOVE "E_VELOC " TO WS-REASON
                       PERFORM 7000-EMIT-RECEIPT
                       EXIT PARAGRAPH
               END-COMPUTE
           ELSE
               MOVE WS-DEBIT-NUM TO WS-PROJ-TOTAL
           END-IF
           IF WS-PROJ-TOTAL > WS-DAILY-CAP
               MOVE "E_VELOC " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    ATOMIC DOUBLE-ENTRY COMP-3 GENERAL LEDGER COMMIT + ROLLBACK
           MOVE WS-GL-TOTAL-DR TO WS-SAVE-DR
           MOVE WS-GL-TOTAL-CR TO WS-SAVE-CR
           MOVE 0 TO WS-OVF-FLAG
           ADD WS-DEBIT-NUM TO WS-GL-TOTAL-DR
               ON SIZE ERROR MOVE 1 TO WS-OVF-FLAG
           END-ADD
           ADD WS-CREDIT-NUM TO WS-GL-TOTAL-CR
               ON SIZE ERROR MOVE 1 TO WS-OVF-FLAG
           END-ADD

           IF WS-OVF-FLAG = 1 OR WS-GL-TOTAL-DR NOT = WS-GL-TOTAL-CR
               MOVE WS-SAVE-DR TO WS-GL-TOTAL-DR
               MOVE WS-SAVE-CR TO WS-GL-TOTAL-CR
               MOVE "E_BALANC" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    Update O(1) Single-Use Nonce Store & Daily Velocity Table
           ADD 1 TO WS-NONCE-COUNT
           MOVE WS-NONCE-NORM TO WS-NONCE-ITEM(WS-NONCE-COUNT)
           MOVE WS-NONCE-COUNT TO WS-NONCE-HT(WS-SLOT)

           IF WS-ACCT-IDX > 0
               MOVE WS-PROJ-TOTAL TO WS-V-TOTAL(WS-ACCT-IDX)
           ELSE
               ADD 1 TO WS-ACCT-COUNT
               MOVE WS-DR-NORM TO WS-V-ACCT(WS-ACCT-COUNT)
               MOVE WS-DEBIT-NUM TO WS-V-TOTAL(WS-ACCT-COUNT)
           END-IF

      *    Advance Cryptographic Hash-Chain Head & Full 256-Bit State
           MOVE "SHA " TO AC-MODE
           MOVE 256 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE AEGIS-WIRE-FRAME TO AC-MSG-BUF(1:256)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           MOVE AC-DIGEST-HEX TO WS-FRAME-HASH
           MOVE WS-FRAME-HASH(1:16) TO WS-CHAIN-HEAD

           MOVE "SHA " TO AC-MODE
           MOVE 128 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           STRING WS-STATE-HASH WS-FRAME-HASH
               DELIMITED BY SIZE INTO AC-MSG-BUF(1:128)
           END-STRING
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           MOVE AC-DIGEST-HEX TO WS-STATE-HASH

           MOVE WS-SEQ-NUM TO WS-LAST-SEQ
           MOVE "POSTED  " TO WS-STATUS
           MOVE "OK_0000 " TO WS-REASON
           PERFORM 7000-EMIT-RECEIPT.

      *----------------------------------------------------------------*
      * 3100..3800: HMAC-Authenticated Monotonic Checkpoint Protocol   *
      *----------------------------------------------------------------*
       3100-CKPT-SAVE-HDR.
           IF LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           ADD 1 TO WS-EPOCH-ID
               ON SIZE ERROR
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
           END-ADD
           MOVE 1 TO WS-SAVE-NON-POS WS-SAVE-VEL-POS
           MOVE 0 TO WS-SAVE-NON-CHK WS-SAVE-VEL-CHK
           MOVE SPACES TO WS-CKPT-HDR-REC
           MOVE "CKPT01" TO CH-MAGIC
           MOVE WS-EPOCH-ID TO CH-EPOCH
           MOVE WS-LAST-SEQ TO CH-LAST-SEQ
           MOVE WS-POSTED-CNT TO CH-POSTED
           MOVE WS-REJECT-CNT TO CH-REJECTED
           MOVE WS-GL-TOTAL-DR TO CH-TOTAL-DR
           MOVE WS-GL-TOTAL-CR TO CH-TOTAL-CR
           MOVE WS-NONCE-COUNT TO CH-NONCE-CNT
           MOVE WS-ACCT-COUNT TO CH-ACCT-CNT
           MOVE WS-CHAIN-HEAD TO CH-CHAIN-HEAD
           MOVE WS-STATE-HASH TO CH-STATE-HASH
           MOVE CH-PAYLOAD TO AC-MSG-BUF(1:192)
           PERFORM 3950-SIGN-CKPT-192
           MOVE AC-DIGEST-HEX TO CH-HMAC
           MOVE WS-CKPT-HDR-REC TO AEGIS-WIRE-FRAME
           PERFORM 3910-CKPT-OK.

       3200-CKPT-SAVE-NONCE.
           IF LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           IF WS-SAVE-NON-POS > WS-NONCE-COUNT
               MOVE SPACES TO AEGIS-RECEIPT-FRAME
               MOVE "END_CKPT" TO RC-STATUS
               MOVE "OK_0000 " TO RC-REASON-CODE
               EXIT PARAGRAPH
           END-IF
           ADD 1 TO WS-SAVE-NON-CHK
           MOVE SPACES TO WS-CKPT-NON-REC
           MOVE "CKNON1" TO CN-MAGIC
           MOVE WS-EPOCH-ID TO CN-EPOCH
           MOVE WS-SAVE-NON-CHK TO CN-CHUNK
           MOVE 0 TO WS-CK-CNT
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > 10 OR WS-SAVE-NON-POS > WS-NONCE-COUNT
               MOVE WS-NONCE-ITEM(WS-SAVE-NON-POS) TO CN-ITEM(WS-I)
               ADD 1 TO WS-SAVE-NON-POS
               ADD 1 TO WS-CK-CNT
           END-PERFORM
           MOVE WS-CK-CNT TO CN-COUNT
           MOVE WS-STATE-HASH(1:12) TO CN-HASH-TAG
           MOVE CN-PAYLOAD TO AC-MSG-BUF(1:192)
           PERFORM 3950-SIGN-CKPT-192
           MOVE AC-DIGEST-HEX TO CN-HMAC
           MOVE WS-CKPT-NON-REC TO AEGIS-WIRE-FRAME
           PERFORM 3910-CKPT-OK.

       3300-CKPT-SAVE-VELOC.
           IF LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           IF WS-SAVE-VEL-POS > WS-ACCT-COUNT
               MOVE SPACES TO AEGIS-RECEIPT-FRAME
               MOVE "END_CKPT" TO RC-STATUS
               MOVE "OK_0000 " TO RC-REASON-CODE
               EXIT PARAGRAPH
           END-IF
           ADD 1 TO WS-SAVE-VEL-CHK
           MOVE SPACES TO WS-CKPT-VEL-REC
           MOVE "CKVEL1" TO CV-MAGIC
           MOVE WS-EPOCH-ID TO CV-EPOCH
           MOVE WS-SAVE-VEL-CHK TO CV-CHUNK
           MOVE 0 TO WS-CK-CNT
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 5
               MOVE 0 TO CV-TOTAL(WS-I)
           END-PERFORM
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > 5 OR WS-SAVE-VEL-POS > WS-ACCT-COUNT
               MOVE WS-V-ACCT(WS-SAVE-VEL-POS) TO CV-ACCT(WS-I)
               MOVE WS-V-TOTAL(WS-SAVE-VEL-POS) TO CV-TOTAL(WS-I)
               ADD 1 TO WS-SAVE-VEL-POS
               ADD 1 TO WS-CK-CNT
           END-PERFORM
           MOVE WS-CK-CNT TO CV-COUNT
           MOVE WS-STATE-HASH(1:37) TO CV-HASH-TAG
           MOVE CV-PAYLOAD TO AC-MSG-BUF(1:192)
           PERFORM 3950-SIGN-CKPT-192
           MOVE AC-DIGEST-HEX TO CV-HMAC
           MOVE WS-CKPT-VEL-REC TO AEGIS-WIRE-FRAME
           PERFORM 3910-CKPT-OK.

       3400-CKPT-LOAD-REC.
           IF LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           MOVE "SCAN" TO WS-EB-MODE
           MOVE 256 TO WS-EB-LEN
           MOVE AEGIS-WIRE-FRAME TO WS-EB-IN
           CALL "AEGIS-EBCDIC" USING WS-EBCDIC-BLK
           IF WS-EB-CLEAN = 0
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           MOVE WF-SIGNED-PAYLOAD TO AC-MSG-BUF(1:192)
           PERFORM 3950-SIGN-CKPT-192
           MOVE "CEQ " TO AC-MODE
           MOVE WF-HMAC-HEX TO AC-CMP-HEX
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           IF AC-CMP-EQUAL NOT = 1
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF

           EVALUATE WF-MAGIC
               WHEN "CKPT01"
                   PERFORM 3500-LOAD-HDR
               WHEN "CKNON1"
                   PERFORM 3600-LOAD-NONCE
               WHEN "CKVEL1"
                   PERFORM 3700-LOAD-VELOC
               WHEN OTHER
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
           END-EVALUATE.

       3500-LOAD-HDR.
           MOVE AEGIS-WIRE-FRAME TO WS-CKPT-HDR-REC
           IF CH-EPOCH NOT NUMERIC OR CH-LAST-SEQ NOT NUMERIC
               OR CH-POSTED NOT NUMERIC OR CH-REJECTED NOT NUMERIC
               OR CH-TOTAL-DR NOT NUMERIC OR CH-TOTAL-CR NOT NUMERIC
               OR CH-NONCE-CNT NOT NUMERIC OR CH-ACCT-CNT NOT NUMERIC
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           PERFORM 1000-RESET-LEDGER
           MOVE CH-EPOCH TO WS-EPOCH-ID
           MOVE CH-LAST-SEQ TO WS-LAST-SEQ
           MOVE CH-POSTED TO WS-POSTED-CNT
           MOVE CH-REJECTED TO WS-REJECT-CNT
           MOVE CH-TOTAL-DR TO WS-GL-TOTAL-DR
           MOVE CH-TOTAL-CR TO WS-GL-TOTAL-CR
           MOVE CH-NONCE-CNT TO WS-EXP-NONCES
           MOVE CH-ACCT-CNT TO WS-EXP-ACCTS
           MOVE CH-CHAIN-HEAD TO WS-CHAIN-HEAD
           MOVE CH-STATE-HASH TO WS-STATE-HASH
           IF WS-EPOCH-ID = 0
               OR WS-GL-TOTAL-DR NOT = WS-GL-TOTAL-CR
               OR WS-EXP-NONCES > 2048
               OR WS-EXP-NONCES NOT = WS-POSTED-CNT
               OR WS-EXP-ACCTS > 256
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           MOVE 1 TO WS-LOAD-ACTIVE
           MOVE 0 TO WS-EXP-NCHUNK WS-EXP-VCHUNK
           PERFORM 3910-CKPT-OK.

       3600-LOAD-NONCE.
           MOVE AEGIS-WIRE-FRAME TO WS-CKPT-NON-REC
           IF WS-LOAD-ACTIVE NOT = 1
               OR CN-EPOCH NOT NUMERIC
               OR CN-CHUNK NOT NUMERIC
               OR CN-COUNT NOT NUMERIC
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           ADD 1 TO WS-EXP-NCHUNK
           MOVE CN-COUNT TO WS-CK-CNT
           IF CN-EPOCH NOT = WS-EPOCH-ID
               OR CN-CHUNK NOT = WS-EXP-NCHUNK
               OR CN-HASH-TAG NOT = WS-STATE-HASH(1:12)
               OR WS-CK-CNT = 0 OR WS-CK-CNT > 10
               OR (WS-NONCE-COUNT + WS-CK-CNT) > WS-EXP-NONCES
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > WS-CK-CNT
               MOVE CN-ITEM(WS-I) TO WS-NORM-IN
               MOVE 16 TO WS-NORM-LEN
               PERFORM 6100-NORM-ID
               MOVE WS-NORM-OUT TO WS-NONCE-NORM
               IF WS-NONCE-NORM = SPACES
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
               END-IF
               MOVE WS-NONCE-NORM TO WS-HASH-KEY
               PERFORM 6000-LOOKUP-NONCE
               IF WS-FOUND = 1
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
               END-IF
               ADD 1 TO WS-NONCE-COUNT
               MOVE WS-NONCE-NORM TO WS-NONCE-ITEM(WS-NONCE-COUNT)
               MOVE WS-NONCE-COUNT TO WS-NONCE-HT(WS-SLOT)
           END-PERFORM
           PERFORM 3910-CKPT-OK.

       3700-LOAD-VELOC.
           MOVE AEGIS-WIRE-FRAME TO WS-CKPT-VEL-REC
           IF WS-LOAD-ACTIVE NOT = 1
               OR CV-EPOCH NOT NUMERIC
               OR CV-CHUNK NOT NUMERIC
               OR CV-COUNT NOT NUMERIC
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           ADD 1 TO WS-EXP-VCHUNK
           MOVE CV-COUNT TO WS-CK-CNT
           IF CV-EPOCH NOT = WS-EPOCH-ID
               OR CV-CHUNK NOT = WS-EXP-VCHUNK
               OR CV-HASH-TAG NOT = WS-STATE-HASH(1:37)
               OR WS-CK-CNT = 0 OR WS-CK-CNT > 5
               OR (WS-ACCT-COUNT + WS-CK-CNT) > WS-EXP-ACCTS
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > WS-CK-CNT
               MOVE SPACES TO WS-NORM-IN
               MOVE CV-ACCT(WS-I) TO WS-NORM-IN(1:12)
               MOVE 12 TO WS-NORM-LEN
               PERFORM 6100-NORM-ID
               MOVE WS-NORM-OUT(1:12) TO WS-DR-NORM
               IF WS-DR-NORM = SPACES
                   OR CV-TOTAL(WS-I) NOT NUMERIC
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
               END-IF
               MOVE CV-TOTAL(WS-I) TO WS-CK-AMT
               IF WS-CK-AMT > WS-DAILY-CAP
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
               END-IF
               MOVE 0 TO WS-FOUND
               PERFORM VARYING WS-J FROM 1 BY 1
                   UNTIL WS-J > WS-ACCT-COUNT OR WS-FOUND = 1
                   IF WS-V-ACCT(WS-J) = WS-DR-NORM
                       MOVE 1 TO WS-FOUND
                   END-IF
               END-PERFORM
               IF WS-FOUND = 1
                   PERFORM 1000-RESET-LEDGER
                   PERFORM 3900-CKPT-FAIL
                   EXIT PARAGRAPH
               END-IF
               ADD 1 TO WS-ACCT-COUNT
               MOVE WS-DR-NORM TO WS-V-ACCT(WS-ACCT-COUNT)
               MOVE WS-CK-AMT TO WS-V-TOTAL(WS-ACCT-COUNT)
           END-PERFORM
           PERFORM 3910-CKPT-OK.

       3800-CKPT-LOAD-FIN.
           IF WS-LOAD-ACTIVE NOT = 1
               OR WS-NONCE-COUNT NOT = WS-EXP-NONCES
               OR WS-ACCT-COUNT NOT = WS-EXP-ACCTS
               OR WS-GL-TOTAL-DR NOT = WS-GL-TOTAL-CR
               PERFORM 1000-RESET-LEDGER
               PERFORM 3900-CKPT-FAIL
               EXIT PARAGRAPH
           END-IF
           MOVE 0 TO WS-LOAD-ACTIVE
           PERFORM 8000-EXPORT-STATS
           PERFORM 3910-CKPT-OK.

       3900-CKPT-FAIL.
           MOVE SPACES TO AEGIS-RECEIPT-FRAME
           MOVE "RCPT01" TO RC-MAGIC
           MOVE 0 TO RC-SEQ-NO RC-POSTED-AMT
           MOVE WS-GL-TOTAL-DR TO RC-LEDGER-DR
           MOVE WS-GL-TOTAL-CR TO RC-LEDGER-CR
           MOVE "REJECTED" TO RC-STATUS
           MOVE "E_CKPT  " TO RC-REASON-CODE
           MOVE WS-CHAIN-HEAD TO RC-CHAIN-HEAD
           MOVE ALL "0" TO RC-HMAC-HEX.

       3910-CKPT-OK.
           MOVE SPACES TO AEGIS-RECEIPT-FRAME
           MOVE "RCPT01" TO RC-MAGIC
           MOVE WS-EPOCH-ID TO RC-SEQ-NO
           MOVE 0 TO RC-POSTED-AMT
           MOVE WS-GL-TOTAL-DR TO RC-LEDGER-DR
           MOVE WS-GL-TOTAL-CR TO RC-LEDGER-CR
           MOVE "OK_CKPT " TO RC-STATUS
           MOVE "OK_0000 " TO RC-REASON-CODE
           MOVE WS-CHAIN-HEAD TO RC-CHAIN-HEAD
           MOVE ALL "0" TO RC-HMAC-HEX.

       3950-SIGN-CKPT-192.
           MOVE "HMAC" TO AC-MODE
           MOVE 192 TO AC-MSG-LEN
           MOVE LK-RCPT-KEY-LEN TO AC-KEY-LEN
           MOVE SPACES TO AC-KEY-BUF
           MOVE LK-RCPT-KEY(1:LK-RCPT-KEY-LEN)
               TO AC-KEY-BUF(1:LK-RCPT-KEY-LEN)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK.

      *----------------------------------------------------------------*
      * 6000: Zero-GMP O(1) Open-Addressed Hash Lookup for Nonces      *
      *----------------------------------------------------------------*
       6000-LOOKUP-NONCE.
           MOVE WS-HK-W(1) TO WS-HVAL
           ADD WS-HK-W(2) TO WS-HVAL
           ADD WS-HK-W(3) TO WS-HVAL
           ADD WS-HK-W(4) TO WS-HVAL
           MOVE WS-HV-B1 TO WS-B-LO
           ADD WS-HV-B3 TO WS-B-LO
           MOVE WS-HV-B2 TO WS-B-HI
           ADD WS-HV-B4 TO WS-B-HI
           MOVE WS-B-LO TO WS-SLOT
           ADD WS-HI16(WS-B-HI + 1) TO WS-SLOT
           ADD 1 TO WS-SLOT
           MOVE 0 TO WS-FOUND
           MOVE 0 TO WS-PROBES
           PERFORM UNTIL WS-PROBES >= 4096
               MOVE WS-NONCE-HT(WS-SLOT) TO WS-HT-IDX
               IF WS-HT-IDX = 0
                   EXIT PERFORM
               END-IF
               IF WS-NONCE-ITEM(WS-HT-IDX) = WS-HASH-KEY
                   MOVE 1 TO WS-FOUND
                   EXIT PERFORM
               END-IF
               ADD 1 TO WS-SLOT
               IF WS-SLOT > 4096
                   MOVE 1 TO WS-SLOT
               END-IF
               ADD 1 TO WS-PROBES
           END-PERFORM.

      *----------------------------------------------------------------*
      * 6100: Zero-GMP Uppercase + Strip-Spaces Identity Normalizer    *
      *----------------------------------------------------------------*
       6100-NORM-ID.
           MOVE SPACES TO WS-NORM-OUT
           MOVE 0 TO WS-NORM-POS
           PERFORM VARYING WS-K FROM 1 BY 1 UNTIL WS-K > WS-NORM-LEN
               MOVE WS-NI-B(WS-K) TO WS-NORM-ORD
               IF WS-NORM-ORD NOT = 32
                   IF WS-NORM-ORD >= 97 AND WS-NORM-ORD <= 122
                       SUBTRACT 32 FROM WS-NORM-ORD
                   END-IF
                   ADD 1 TO WS-NORM-POS
                   MOVE WS-NORM-ORD TO WS-NO-B(WS-NORM-POS)
               END-IF
           END-PERFORM.

       7000-EMIT-RECEIPT.
           IF WS-STATUS = "POSTED  "
               ADD 1 TO WS-POSTED-CNT
           ELSE
               ADD 1 TO WS-REJECT-CNT
           END-IF

           MOVE SPACES TO AEGIS-RECEIPT-FRAME
           MOVE "RCPT01" TO RC-MAGIC
           IF WS-EB-CLEAN = 1 AND WF-SEQ-NO NUMERIC
               MOVE WF-SEQ-NO TO RC-SEQ-NO
           ELSE
               MOVE 0 TO RC-SEQ-NO
           END-IF
           IF WS-EB-CLEAN = 1
               MOVE WF-NONCE TO RC-NONCE
           ELSE
               MOVE "E-EBCDIC-NONCE  " TO RC-NONCE
           END-IF
           MOVE WS-STATUS TO RC-STATUS
           MOVE WS-REASON TO RC-REASON-CODE
           IF WS-STATUS = "POSTED  "
               MOVE WS-DEBIT-NUM TO RC-POSTED-AMT
           ELSE
               MOVE 0 TO RC-POSTED-AMT
           END-IF
           MOVE WS-GL-TOTAL-DR TO RC-LEDGER-DR
           MOVE WS-GL-TOTAL-CR TO RC-LEDGER-CR
           STRING "CHAIN:" WS-STATE-HASH(1:15)
               DELIMITED BY SIZE INTO RC-LEDGER-HASH
           END-STRING
           MOVE WS-CHAIN-HEAD TO RC-CHAIN-HEAD

      *    Sign 128-Byte Receipt Payload with Pure-COBOL HMAC-SHA256
           IF LK-RCPT-KEY-LEN = 0 OR LK-RCPT-KEY-LEN > 64
               MOVE ALL "0" TO RC-HMAC-HEX
           ELSE
               MOVE "HMAC" TO AC-MODE
               MOVE 128 TO AC-MSG-LEN
               MOVE SPACES TO AC-MSG-BUF
               MOVE RC-SIGNED-PAYLOAD TO AC-MSG-BUF(1:128)
               MOVE LK-RCPT-KEY-LEN TO AC-KEY-LEN
               MOVE SPACES TO AC-KEY-BUF
               MOVE LK-RCPT-KEY(1:LK-RCPT-KEY-LEN)
                   TO AC-KEY-BUF(1:LK-RCPT-KEY-LEN)
               CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
               MOVE AC-DIGEST-HEX TO RC-HMAC-HEX
           END-IF

           PERFORM 8000-EXPORT-STATS.

       8000-EXPORT-STATS.
           MOVE WS-POSTED-CNT TO LK-ST-POSTED
           MOVE WS-REJECT-CNT TO LK-ST-REJECTED
           MOVE WS-GL-TOTAL-DR TO LK-ST-TOTAL-DR
           MOVE WS-GL-TOTAL-CR TO LK-ST-TOTAL-CR
           MOVE WS-CHAIN-HEAD TO LK-ST-CHAIN-HEAD
           MOVE WS-STATE-HASH TO LK-ST-STATE-HASH.
