      *================================================================*
      * AEGIS-CORE.cob — Mainframe Batch Settlement Gateway Binary     *
      * Reads 256-byte signed wire frames from SAP S/4HANA ABAP        *
      * (wire_batch.dat), executes all 9 zero-trust COBOL security     *
      * gates + COMP-3 double-entry GL, and writes 192-byte signed     *
      * settlement receipts (receipt_batch.dat) back to SAP ABAP.      *
      * Optional Env Vars:                                             *
      *   AEGIS_WIRE_KEY        (1..64 ASCII bytes, overrides demo)    *
      *   AEGIS_RCPT_KEY        (1..64 ASCII bytes, overrides demo)    *
      *   AEGIS_CHECKPOINT_FILE (HMAC-authenticated state checkpoint)  *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-CORE.

       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT WIRE-IN-FILE
               ASSIGN TO "wire_batch.dat"
               ORGANIZATION IS LINE SEQUENTIAL
               FILE STATUS IS WS-IN-STAT.
           SELECT RCPT-OUT-FILE
               ASSIGN TO "receipt_batch.dat"
               ORGANIZATION IS LINE SEQUENTIAL
               FILE STATUS IS WS-OUT-STAT.
           SELECT CKPT-FILE
               ASSIGN TO WS-CKPT-PATH
               ORGANIZATION IS LINE SEQUENTIAL
               FILE STATUS IS WS-CKPT-STAT.

       DATA DIVISION.
       FILE SECTION.
       FD  WIRE-IN-FILE.
       01  WIRE-IN-REC                 PIC X(256).

       FD  RCPT-OUT-FILE.
       01  RCPT-OUT-REC                PIC X(192).

       FD  CKPT-FILE.
       01  CKPT-REC                    PIC X(256).

       WORKING-STORAGE SECTION.
       01  WS-IN-STAT                  PIC X(02).
       01  WS-OUT-STAT                 PIC X(02).
       01  WS-CKPT-STAT                PIC X(02).
       01  WS-EOF                      PIC 9(01) VALUE 0.
       01  WS-CKPT-EOF                 PIC 9(01) VALUE 0.
       01  WS-CMD                      PIC X(04).
       01  WS-CKPT-PATH                PIC X(256) VALUE SPACES.
       01  WS-CKPT-ENV                 PIC X(257) VALUE SPACES.
       01  WS-CKPT-ENV-ARR REDEFINES WS-CKPT-ENV.
           05  WS-CKPT-B               USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 257.
       01  WS-ENV-BUF                  PIC X(65) VALUE SPACES.
       01  WS-ENV-ARR REDEFINES WS-ENV-BUF.
           05  WS-ENV-B                USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 65.
       01  WS-ENV-LEN                  PIC 9(04) COMP-5 VALUE 0.
       01  WS-ENV-I                    PIC 9(04) COMP-5 VALUE 0.
       01  WS-ENV-OK                   PIC 9(01) VALUE 1.
       01  WS-KEY-SRC                  PIC X(04) VALUE "DEMO".

      * Bilateral Keys (env override via AEGIS_WIRE_KEY / RCPT_KEY)
       01  WS-KEYS-BLK.
           05  WS-WIRE-KEY-LEN         PIC 9(04) COMP-5 VALUE 32.
           05  WS-WIRE-KEY             PIC X(64)
               VALUE "AEGIS-SAP-TO-ZOS-WIRE-KEY-2026!!".
           05  WS-RCPT-KEY-LEN         PIC 9(04) COMP-5 VALUE 32.
           05  WS-RCPT-KEY             PIC X(64)
               VALUE "AEGIS-ZOS-TO-SAP-RCPT-KEY-2026!!".

       COPY "AEGIS-WIRE.cpy".
       COPY "AEGIS-RECEIPT.cpy".

       01  WS-STATS-BLK.
           05  WS-ST-POSTED            PIC 9(08) COMP-5.
           05  WS-ST-REJECTED          PIC 9(08) COMP-5.
           05  WS-ST-TOTAL-DR          PIC 9(13)V99.
           05  WS-ST-TOTAL-CR          PIC 9(13)V99.
           05  WS-ST-CHAIN-HEAD        PIC X(16).
           05  WS-ST-STATE-HASH        PIC X(64).

       01  WS-FMT-DR                   PIC Z,ZZZ,ZZZ,ZZZ,ZZ9.99.
       01  WS-FMT-CR                   PIC Z,ZZZ,ZZZ,ZZZ,ZZ9.99.
       01  WS-FMT-AMT                  PIC Z,ZZZ,ZZZ,ZZZ,ZZ9.99.

       PROCEDURE DIVISION.
       0000-MAIN.
           DISPLAY "=================================================="
           DISPLAY " MAINFRAME-AEGIS (z/OS COBOL) SETTLEMENT GATEWAY"
           DISPLAY "=================================================="

           PERFORM 1000-LOAD-ENV-KEYS

           MOVE "INIT" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK

           MOVE SPACES TO WS-CKPT-ENV WS-CKPT-PATH
           ACCEPT WS-CKPT-ENV FROM ENVIRONMENT "AEGIS_CHECKPOINT_FILE"
           IF WS-CKPT-ENV NOT = SPACES
               PERFORM 1200-VALIDATE-CKPT-ENV
               MOVE WS-CKPT-ENV(1:256) TO WS-CKPT-PATH
               PERFORM 2000-LOAD-CHECKPOINT
           END-IF

           OPEN INPUT WIRE-IN-FILE
           IF WS-IN-STAT NOT = "00"
               DISPLAY "ERROR: Cannot open wire_batch.dat STATUS="
                       WS-IN-STAT
               STOP RUN RETURNING 1
           END-IF

           OPEN OUTPUT RCPT-OUT-FILE
           IF WS-OUT-STAT NOT = "00"
               DISPLAY "ERROR: Cannot open receipt_batch.dat STATUS="
                       WS-OUT-STAT
               CLOSE WIRE-IN-FILE
               STOP RUN RETURNING 1
           END-IF

           PERFORM UNTIL WS-EOF = 1
               READ WIRE-IN-FILE INTO AEGIS-WIRE-FRAME
                   AT END
                       MOVE 1 TO WS-EOF
                   NOT AT END
                       IF WS-IN-STAT NOT = "00"
                           DISPLAY "ERROR: Wire read failed STATUS="
                                   WS-IN-STAT
                           CLOSE WIRE-IN-FILE
                           CLOSE RCPT-OUT-FILE
                           STOP RUN RETURNING 3
                       END-IF
                       MOVE "POST" TO WS-CMD
                       CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                                 AEGIS-WIRE-FRAME
                                                 AEGIS-RECEIPT-FRAME
                                                 WS-STATS-BLK
                       MOVE AEGIS-RECEIPT-FRAME TO RCPT-OUT-REC
                       WRITE RCPT-OUT-REC
                       IF WS-OUT-STAT NOT = "00"
                           DISPLAY "ERROR: Receipt write STATUS="
                                   WS-OUT-STAT
                           CLOSE WIRE-IN-FILE
                           CLOSE RCPT-OUT-FILE
                           STOP RUN RETURNING 4
                       END-IF
                       MOVE RC-POSTED-AMT TO WS-FMT-AMT
                       DISPLAY "  SEQ=" RC-SEQ-NO
                               " NONCE=" RC-NONCE
                               " -> " RC-STATUS
                               " [" RC-REASON-CODE "]"
                               " POSTED=$" WS-FMT-AMT
               END-READ
           END-PERFORM

           CLOSE WIRE-IN-FILE
           CLOSE RCPT-OUT-FILE
           IF WS-OUT-STAT NOT = "00"
               DISPLAY "ERROR: Receipt close STATUS=" WS-OUT-STAT
               STOP RUN RETURNING 4
           END-IF

           MOVE WS-ST-TOTAL-DR TO WS-FMT-DR
           MOVE WS-ST-TOTAL-CR TO WS-FMT-CR
           DISPLAY "--------------------------------------------------"
           DISPLAY " BATCH SUMMARY: POSTED=" WS-ST-POSTED
                   " REJECTED=" WS-ST-REJECTED
           DISPLAY " COMP-3 GL DR=$" WS-FMT-DR
                   " CR=$" WS-FMT-CR
           IF WS-ST-TOTAL-DR = WS-ST-TOTAL-CR
               DISPLAY " DOUBLE-ENTRY INVARIANT: BALANCED (0.00 DRIFT)"
           ELSE
               DISPLAY " DOUBLE-ENTRY INVARIANT: VIOLATION!"
               STOP RUN RETURNING 2
           END-IF

           IF WS-CKPT-PATH NOT = SPACES
               PERFORM 3000-SAVE-CHECKPOINT
           END-IF

           DISPLAY " CHAIN HEAD  : " WS-ST-CHAIN-HEAD
           DISPLAY " LEDGER HASH : " WS-ST-STATE-HASH
           DISPLAY "=================================================="
           STOP RUN RETURNING 0.

       1000-LOAD-ENV-KEYS.
           MOVE SPACES TO WS-ENV-BUF
           ACCEPT WS-ENV-BUF FROM ENVIRONMENT "AEGIS_WIRE_KEY"
           IF WS-ENV-BUF NOT = SPACES
               PERFORM 1100-MEASURE-ENV-BUF
               IF WS-ENV-LEN = 0 OR WS-ENV-LEN > 64 OR WS-ENV-OK = 0
                   DISPLAY "ERROR: AEGIS_WIRE_KEY invalid or oversized"
                   STOP RUN RETURNING 6
               END-IF
               MOVE WS-ENV-LEN TO WS-WIRE-KEY-LEN
               MOVE WS-ENV-BUF(1:64) TO WS-WIRE-KEY
               MOVE "ENV " TO WS-KEY-SRC
           END-IF

           MOVE SPACES TO WS-ENV-BUF
           ACCEPT WS-ENV-BUF FROM ENVIRONMENT "AEGIS_RCPT_KEY"
           IF WS-ENV-BUF NOT = SPACES
               PERFORM 1100-MEASURE-ENV-BUF
               IF WS-ENV-LEN = 0 OR WS-ENV-LEN > 64 OR WS-ENV-OK = 0
                   DISPLAY "ERROR: AEGIS_RCPT_KEY invalid or oversized"
                   STOP RUN RETURNING 6
               END-IF
               MOVE WS-ENV-LEN TO WS-RCPT-KEY-LEN
               MOVE WS-ENV-BUF(1:64) TO WS-RCPT-KEY
               MOVE "ENV " TO WS-KEY-SRC
           END-IF.

       1100-MEASURE-ENV-BUF.
           MOVE 1 TO WS-ENV-OK
           MOVE 65 TO WS-ENV-LEN
           PERFORM UNTIL WS-ENV-LEN = 0
               IF WS-ENV-BUF(WS-ENV-LEN:1) NOT = SPACE
                   EXIT PERFORM
               END-IF
               SUBTRACT 1 FROM WS-ENV-LEN
           END-PERFORM
           PERFORM VARYING WS-ENV-I FROM 1 BY 1
               UNTIL WS-ENV-I > WS-ENV-LEN OR WS-ENV-OK = 0
               IF WS-ENV-B(WS-ENV-I) < 32 OR WS-ENV-B(WS-ENV-I) > 126
                   MOVE 0 TO WS-ENV-OK
               END-IF
           END-PERFORM.

       1200-VALIDATE-CKPT-ENV.
           MOVE 1 TO WS-ENV-OK
           MOVE 257 TO WS-ENV-LEN
           PERFORM UNTIL WS-ENV-LEN = 0
               IF WS-CKPT-ENV(WS-ENV-LEN:1) NOT = SPACE
                   EXIT PERFORM
               END-IF
               SUBTRACT 1 FROM WS-ENV-LEN
           END-PERFORM
           PERFORM VARYING WS-ENV-I FROM 1 BY 1
               UNTIL WS-ENV-I > WS-ENV-LEN OR WS-ENV-OK = 0
               IF WS-CKPT-B(WS-ENV-I) < 32 OR WS-CKPT-B(WS-ENV-I) > 126
                   MOVE 0 TO WS-ENV-OK
               END-IF
           END-PERFORM
           IF WS-ENV-LEN = 0 OR WS-ENV-LEN > 256 OR WS-ENV-OK = 0
               DISPLAY "ERROR: AEGIS_CHECKPOINT_FILE invalid path"
               STOP RUN RETURNING 5
           END-IF.

       2000-LOAD-CHECKPOINT.
           OPEN INPUT CKPT-FILE
           IF WS-CKPT-STAT = "35"
               DISPLAY " [CKPT] Starting fresh epoch (no prior file)"
               EXIT PARAGRAPH
           END-IF
           IF WS-CKPT-STAT NOT = "00"
               DISPLAY "ERROR: Checkpoint open STATUS=" WS-CKPT-STAT
               STOP RUN RETURNING 5
           END-IF
           MOVE 0 TO WS-CKPT-EOF
           PERFORM UNTIL WS-CKPT-EOF = 1
               READ CKPT-FILE INTO AEGIS-WIRE-FRAME
                   AT END
                       MOVE 1 TO WS-CKPT-EOF
                   NOT AT END
                       IF WS-CKPT-STAT NOT = "00"
                           DISPLAY "ERROR: Checkpoint read STATUS="
                                   WS-CKPT-STAT
                           CLOSE CKPT-FILE
                           STOP RUN RETURNING 5
                       END-IF
                       MOVE "LOAD" TO WS-CMD
                       CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                                 AEGIS-WIRE-FRAME
                                                 AEGIS-RECEIPT-FRAME
                                                 WS-STATS-BLK
                       IF RC-STATUS NOT = "OK_CKPT "
                           DISPLAY "ERROR: Checkpoint tampered/invalid"
                           CLOSE CKPT-FILE
                           STOP RUN RETURNING 5
                       END-IF
               END-READ
           END-PERFORM
           CLOSE CKPT-FILE
           MOVE "LFIN" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS NOT = "OK_CKPT "
               DISPLAY "ERROR: Checkpoint truncated or unbalanced"
               STOP RUN RETURNING 5
           END-IF
           DISPLAY " [CKPT] Verified prior epoch=" RC-SEQ-NO
                   " HEAD=" WS-ST-CHAIN-HEAD.

       3000-SAVE-CHECKPOINT.
           OPEN OUTPUT CKPT-FILE
           IF WS-CKPT-STAT NOT = "00"
               DISPLAY "ERROR: Checkpoint write open STATUS="
                       WS-CKPT-STAT
               STOP RUN RETURNING 5
           END-IF

           MOVE "SHDR" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK
           IF RC-STATUS NOT = "OK_CKPT "
               CLOSE CKPT-FILE
               STOP RUN RETURNING 5
           END-IF
           MOVE AEGIS-WIRE-FRAME TO CKPT-REC
           WRITE CKPT-REC
           IF WS-CKPT-STAT NOT = "00"
               CLOSE CKPT-FILE
               STOP RUN RETURNING 5
           END-IF

           PERFORM UNTIL RC-STATUS = "END_CKPT"
               MOVE "SNON" TO WS-CMD
               CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                         AEGIS-WIRE-FRAME
                                         AEGIS-RECEIPT-FRAME
                                         WS-STATS-BLK
               IF RC-STATUS = "OK_CKPT "
                   MOVE AEGIS-WIRE-FRAME TO CKPT-REC
                   WRITE CKPT-REC
                   IF WS-CKPT-STAT NOT = "00"
                       CLOSE CKPT-FILE
                       STOP RUN RETURNING 5
                   END-IF
               ELSE
                   IF RC-STATUS NOT = "END_CKPT"
                       CLOSE CKPT-FILE
                       STOP RUN RETURNING 5
                   END-IF
               END-IF
           END-PERFORM

           MOVE SPACES TO RC-STATUS
           PERFORM UNTIL RC-STATUS = "END_CKPT"
               MOVE "SVEL" TO WS-CMD
               CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                         AEGIS-WIRE-FRAME
                                         AEGIS-RECEIPT-FRAME
                                         WS-STATS-BLK
               IF RC-STATUS = "OK_CKPT "
                   MOVE AEGIS-WIRE-FRAME TO CKPT-REC
                   WRITE CKPT-REC
                   IF WS-CKPT-STAT NOT = "00"
                       CLOSE CKPT-FILE
                       STOP RUN RETURNING 5
                   END-IF
               ELSE
                   IF RC-STATUS NOT = "END_CKPT"
                       CLOSE CKPT-FILE
                       STOP RUN RETURNING 5
                   END-IF
               END-IF
           END-PERFORM

           CLOSE CKPT-FILE
           IF WS-CKPT-STAT NOT = "00"
               DISPLAY "ERROR: Checkpoint close STATUS=" WS-CKPT-STAT
               STOP RUN RETURNING 5
           END-IF.
