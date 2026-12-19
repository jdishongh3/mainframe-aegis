      *================================================================*
      * AEGIS-CORE.cob — Mainframe Batch Settlement Gateway Binary     *
      * Reads 256-byte signed wire frames from SAP S/4HANA ABAP        *
      * (wire_batch.dat), executes all 9 zero-trust COBOL security     *
      * gates + COMP-3 double-entry GL, and writes 192-byte signed     *
      * settlement receipts (receipt_batch.dat) back to SAP ABAP.      *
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

       DATA DIVISION.
       FILE SECTION.
       FD  WIRE-IN-FILE.
       01  WIRE-IN-REC                 PIC X(256).

       FD  RCPT-OUT-FILE.
       01  RCPT-OUT-REC                PIC X(192).

       WORKING-STORAGE SECTION.
       01  WS-IN-STAT                  PIC X(02).
       01  WS-OUT-STAT                 PIC X(02).
       01  WS-EOF                      PIC 9(01) VALUE 0.
       01  WS-CMD                      PIC X(04).

      * Shared Bilateral Keys (matching SAP ABAP ZCL_AEGIS_WIRE)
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

       01  WS-FMT-DR                   PIC ZZZ,ZZZ,ZZ9.99.
       01  WS-FMT-CR                   PIC ZZZ,ZZZ,ZZ9.99.
       01  WS-FMT-AMT                  PIC ZZZ,ZZZ,ZZ9.99.

       PROCEDURE DIVISION.
       0000-MAIN.
           DISPLAY "=================================================="
           DISPLAY " MAINFRAME-AEGIS (z/OS COBOL) SETTLEMENT GATEWAY"
           DISPLAY "=================================================="

           MOVE "INIT" TO WS-CMD
           CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                     AEGIS-WIRE-FRAME
                                     AEGIS-RECEIPT-FRAME
                                     WS-STATS-BLK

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
                       MOVE "POST" TO WS-CMD
                       CALL "AEGIS-LEDGER" USING WS-CMD WS-KEYS-BLK
                                                 AEGIS-WIRE-FRAME
                                                 AEGIS-RECEIPT-FRAME
                                                 WS-STATS-BLK
                       MOVE AEGIS-RECEIPT-FRAME TO RCPT-OUT-REC
                       WRITE RCPT-OUT-REC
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
           DISPLAY " CHAIN HEAD  : " WS-ST-CHAIN-HEAD
           DISPLAY " LEDGER HASH : " WS-ST-STATE-HASH
           DISPLAY "=================================================="
           STOP RUN RETURNING 0.
