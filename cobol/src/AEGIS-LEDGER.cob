      *================================================================*
      * AEGIS-LEDGER.cob — Pure-COBOL Zero-Trust Settlement Engine     *
      * Enforces 9 Deterministic Mainframe Security Gates:             *
      *   1. EBCDIC CP037 / Control-Byte Frame-Smuggling Scan          *
      *   2. Fixed-Width Protocol Magic & Numeric Field Validation     *
      *   3. Pure-COBOL RFC 2104 HMAC-SHA256 Constant-Time Verify      *
      *   4. SHA-256 Hash-Chain Continuity & Monotonic Sequence Guard  *
      *   5. Single-Use Nonce Replay Firewall (2048-slot table)        *
      *   6. Four-Plane Taint & Tier-3 Out-of-Band Approver Mandate    *
      *   7. Exact COMP-3 Double-Entry Conservation (DR == CR)         *
      *   8. Independent Pure-COBOL ISO 7064 Mod-97-10 IBAN Verify     *
      *   9. Per-Account Daily COMP-3 Velocity Circuit Breaker ($25K)  *
      * Emits a Pure-COBOL HMAC-SHA256 Signed 192-Byte Receipt Frame.  *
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

      * Persistent Mainframe General Ledger State (COMP-3 Packed Dec)
       01  WS-LEDGER-STATE.
           05  WS-GL-TOTAL-DR          PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-GL-TOTAL-CR          PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-SAVE-DR              PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-SAVE-CR              PIC S9(13)V99 COMP-3 VALUE 0.
           05  WS-DAILY-CAP            PIC S9(13)V99 COMP-3
                                       VALUE 25000.00.
           05  WS-LAST-SEQ             PIC 9(08) VALUE 0.
           05  WS-CHAIN-HEAD           PIC X(16)
                                       VALUE "0000000000000000".
           05  WS-STATE-HASH           PIC X(64) VALUE ALL "0".
           05  WS-POSTED-CNT           PIC 9(08) COMP-5 VALUE 0.
           05  WS-REJECT-CNT           PIC 9(08) COMP-5 VALUE 0.

       01  WS-NONCE-STORE.
           05  WS-NONCE-COUNT          PIC 9(04) COMP-5 VALUE 0.
           05  WS-NONCE-ITEM           PIC X(16) OCCURS 2048.

       01  WS-VELOCITY-STORE.
           05  WS-ACCT-COUNT           PIC 9(04) COMP-5 VALUE 0.
           05  WS-ACCT-ENTRY           OCCURS 256.
               10  WS-V-ACCT           PIC X(12).
               10  WS-V-TOTAL          PIC S9(13)V99 COMP-3.

       01  WS-SCRATCH.
           05  WS-I                    PIC 9(04) COMP-5.
           05  WS-FOUND                PIC 9(01).
           05  WS-ACCT-IDX             PIC 9(04) COMP-5.
           05  WS-PROJ-TOTAL           PIC S9(13)V99 COMP-3.
           05  WS-REASON               PIC X(08).
           05  WS-STATUS               PIC X(08).
           05  WS-FRAME-HASH           PIC X(64).
           05  WS-DEBIT-NUM            PIC S9(13)V99 COMP-3.
           05  WS-CREDIT-NUM           PIC S9(13)V99 COMP-3.
           05  WS-SEQ-NUM              PIC 9(08).
           05  WS-TIER-NUM             PIC 9(01).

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
           EVALUATE LK-LEDGER-CMD
               WHEN "INIT"
                   PERFORM 1000-RESET-LEDGER
               WHEN "POST"
                   PERFORM 2000-PROCESS-FRAME
               WHEN "STAT"
                   PERFORM 8000-EXPORT-STATS
               WHEN OTHER
                   CONTINUE
           END-EVALUATE
           GOBACK.

       1000-RESET-LEDGER.
           MOVE 0 TO WS-GL-TOTAL-DR WS-GL-TOTAL-CR
                     WS-LAST-SEQ WS-POSTED-CNT WS-REJECT-CNT
                     WS-NONCE-COUNT WS-ACCT-COUNT
           MOVE "0000000000000000" TO WS-CHAIN-HEAD
           MOVE ALL "0" TO WS-STATE-HASH
           PERFORM 8000-EXPORT-STATS.

       2000-PROCESS-FRAME.
           MOVE "REJECTED" TO WS-STATUS
           MOVE "OK_0000 " TO WS-REASON
           MOVE 0 TO WS-DEBIT-NUM WS-CREDIT-NUM WS-SEQ-NUM WS-TIER-NUM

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

      *    GATE 2: Protocol Magic & Strict Numeric Field Checks
           IF WF-MAGIC NOT = "AEGIS1"
               OR WF-SEQ-NO NOT NUMERIC
               OR WF-POST-DATE NOT NUMERIC
               OR WF-TIER NOT NUMERIC
               OR WF-DEBIT-AMT NOT NUMERIC
               OR WF-CREDIT-AMT NOT NUMERIC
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

      *    GATE 5: Single-Use Nonce Replay Firewall
           MOVE 0 TO WS-FOUND
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > WS-NONCE-COUNT OR WS-FOUND = 1
               IF WS-NONCE-ITEM(WS-I) = WF-NONCE
                   MOVE 1 TO WS-FOUND
               END-IF
           END-PERFORM
           IF WS-FOUND = 1
               MOVE "E_REPLAY" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 6: Four-Plane Taint & Tier-3 Out-of-Band Approver Gate
           IF (WS-TIER-NUM = 3
               AND (WF-APPROVER = "NONE    " OR WF-APPROVER = SPACES))
               OR (WF-PLANE = "X" AND WS-TIER-NUM >= 2
                   AND (WF-APPROVER = "NONE    "
                        OR WF-APPROVER = SPACES))
               MOVE "E_TIER3 " TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    GATE 7: Exact COMP-3 Double-Entry Conservation Invariant
           IF WS-DEBIT-NUM NOT = WS-CREDIT-NUM
               OR WS-DEBIT-NUM <= 0
               OR WF-DEBIT-ACCT = WF-CREDIT-ACCT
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
           MOVE 0 TO WS-ACCT-IDX
           PERFORM VARYING WS-I FROM 1 BY 1
               UNTIL WS-I > WS-ACCT-COUNT OR WS-ACCT-IDX > 0
               IF WS-V-ACCT(WS-I) = WF-DEBIT-ACCT
                   MOVE WS-I TO WS-ACCT-IDX
               END-IF
           END-PERFORM
           IF WS-ACCT-IDX > 0
               COMPUTE WS-PROJ-TOTAL =
                   WS-V-TOTAL(WS-ACCT-IDX) + WS-DEBIT-NUM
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
           ADD WS-DEBIT-NUM TO WS-GL-TOTAL-DR
           ADD WS-CREDIT-NUM TO WS-GL-TOTAL-CR

           IF WS-GL-TOTAL-DR NOT = WS-GL-TOTAL-CR
               MOVE WS-SAVE-DR TO WS-GL-TOTAL-DR
               MOVE WS-SAVE-CR TO WS-GL-TOTAL-CR
               MOVE "E_BALANC" TO WS-REASON
               PERFORM 7000-EMIT-RECEIPT
               EXIT PARAGRAPH
           END-IF

      *    Update Single-Use Nonce Store & Per-Account Velocity Table
           IF WS-NONCE-COUNT < 2048
               ADD 1 TO WS-NONCE-COUNT
               MOVE WF-NONCE TO WS-NONCE-ITEM(WS-NONCE-COUNT)
           END-IF
           IF WS-ACCT-IDX > 0
               MOVE WS-PROJ-TOTAL TO WS-V-TOTAL(WS-ACCT-IDX)
           ELSE
               IF WS-ACCT-COUNT < 256
                   ADD 1 TO WS-ACCT-COUNT
                   MOVE WF-DEBIT-ACCT TO WS-V-ACCT(WS-ACCT-COUNT)
                   MOVE WS-DEBIT-NUM TO WS-V-TOTAL(WS-ACCT-COUNT)
               END-IF
           END-IF

      *    Advance Cryptographic Hash-Chain Head & Ledger State Hash
           MOVE "SHA " TO AC-MODE
           MOVE 256 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           MOVE AEGIS-WIRE-FRAME TO AC-MSG-BUF(1:256)
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           MOVE AC-DIGEST-HEX TO WS-FRAME-HASH
           MOVE WS-FRAME-HASH(1:16) TO WS-CHAIN-HEAD

           MOVE "SHA " TO AC-MODE
           MOVE 64 TO AC-MSG-LEN
           MOVE SPACES TO AC-MSG-BUF
           STRING WS-STATE-HASH(1:32) WS-FRAME-HASH(1:32)
               DELIMITED BY SIZE INTO AC-MSG-BUF(1:64)
           END-STRING
           CALL "AEGIS-SHA256" USING AEGIS-CRYPTO-BLK
           MOVE AC-DIGEST-HEX TO WS-STATE-HASH

           MOVE WS-SEQ-NUM TO WS-LAST-SEQ
           MOVE "POSTED  " TO WS-STATUS
           MOVE "OK_0000 " TO WS-REASON
           PERFORM 7000-EMIT-RECEIPT.

       7000-EMIT-RECEIPT.
           IF WS-STATUS = "POSTED  "
               ADD 1 TO WS-POSTED-CNT
           ELSE
               ADD 1 TO WS-REJECT-CNT
           END-IF

           MOVE SPACES TO AEGIS-RECEIPT-FRAME
           MOVE "RCPT01" TO RC-MAGIC
           IF WF-SEQ-NO NUMERIC
               MOVE WF-SEQ-NO TO RC-SEQ-NO
           ELSE
               MOVE 0 TO RC-SEQ-NO
           END-IF
           MOVE WF-NONCE TO RC-NONCE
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

           PERFORM 8000-EXPORT-STATS.

       8000-EXPORT-STATS.
           MOVE WS-POSTED-CNT TO LK-ST-POSTED
           MOVE WS-REJECT-CNT TO LK-ST-REJECTED
           MOVE WS-GL-TOTAL-DR TO LK-ST-TOTAL-DR
           MOVE WS-GL-TOTAL-CR TO LK-ST-TOTAL-CR
           MOVE WS-CHAIN-HEAD TO LK-ST-CHAIN-HEAD
           MOVE WS-STATE-HASH TO LK-ST-STATE-HASH.
