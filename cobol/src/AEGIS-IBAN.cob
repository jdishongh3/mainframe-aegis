      *================================================================*
      * AEGIS-IBAN.cob — Pure-COBOL ISO 7064 Mod-97-10 IBAN Verifier   *
      * Validates structure (CCkk + BBAN, 15..34 alphanumeric chars)   *
      * and exact Mod-97-10 check-digit arithmetic in COMP-5 integers. *
      *================================================================*
       IDENTIFICATION DIVISION.
       PROGRAM-ID. AEGIS-IBAN.

       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-LEN                      PIC 9(04) COMP-5.
       01  WS-I                        PIC 9(04) COMP-5.
       01  WS-ORD                      PIC 9(04) COMP-5.
       01  WS-CH                       PIC X(01).
       01  WS-REM                      PIC 9(09) COMP-5.
       01  WS-Q                        PIC 9(09) COMP-5.
       01  WS-ACC                      PIC 9(09) COMP-5.
       01  WS-VAL                      PIC 9(04) COMP-5.
       01  WS-BAD                      PIC 9(01).

       LINKAGE SECTION.
       01  LK-IBAN-BLK.
           05  LK-IBAN-IN              PIC X(34).
           05  LK-IBAN-ARR REDEFINES LK-IBAN-IN.
               10  LK-IBAN-B           USAGE BINARY-CHAR UNSIGNED
                                       OCCURS 34.
           05  LK-IBAN-VALID           PIC 9(01).
           05  LK-IBAN-MOD97           PIC 9(02).

       PROCEDURE DIVISION USING LK-IBAN-BLK.
       0000-MAIN.
           MOVE 0 TO LK-IBAN-VALID
           MOVE 99 TO LK-IBAN-MOD97
           MOVE 0 TO WS-BAD

      *    Determine trimmed IBAN length (strip trailing spaces only)
           MOVE 34 TO WS-LEN
           PERFORM UNTIL WS-LEN = 0
               IF LK-IBAN-IN(WS-LEN:1) NOT = SPACE
                   EXIT PERFORM
               END-IF
               SUBTRACT 1 FROM WS-LEN
           END-PERFORM

           IF WS-LEN < 15 OR WS-LEN > 34
               GOBACK
           END-IF

      *    Validate characters: [1..2]=A-Z, [3..4]=0-9, [5..N]=A-Z0-9
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > WS-LEN
               MOVE LK-IBAN-B(WS-I) TO WS-ORD
               IF WS-I <= 2
                   IF WS-ORD < 65 OR WS-ORD > 90
                       MOVE 1 TO WS-BAD
                   END-IF
               ELSE
                   IF WS-I <= 4
                       IF WS-ORD < 48 OR WS-ORD > 57
                           MOVE 1 TO WS-BAD
                       END-IF
                   ELSE
                       IF NOT ((WS-ORD >= 48 AND WS-ORD <= 57)
                           OR  (WS-ORD >= 65 AND WS-ORD <= 90))
                           MOVE 1 TO WS-BAD
                       END-IF
                   END-IF
               END-IF
           END-PERFORM

           IF WS-BAD = 1
               GOBACK
           END-IF

      *    ISO 13616 check digits must be in valid range 02..98
           IF LK-IBAN-IN(3:2) = "00"
               OR LK-IBAN-IN(3:2) = "01"
               OR LK-IBAN-IN(3:2) = "99"
               GOBACK
           END-IF

      *    ISO 13616 Rearrangement: process [5..WS-LEN] then [1..4]
           MOVE 0 TO WS-REM
           PERFORM VARYING WS-I FROM 5 BY 1 UNTIL WS-I > WS-LEN
               MOVE LK-IBAN-B(WS-I) TO WS-ORD
               PERFORM 1000-ACCUM-MOD97
           END-PERFORM
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 4
               MOVE LK-IBAN-B(WS-I) TO WS-ORD
               PERFORM 1000-ACCUM-MOD97
           END-PERFORM

           MOVE WS-REM TO LK-IBAN-MOD97
           IF WS-REM = 1
               MOVE 1 TO LK-IBAN-VALID
           END-IF

           GOBACK.

       1000-ACCUM-MOD97.
           IF WS-ORD >= 48 AND WS-ORD <= 57
               COMPUTE WS-VAL = WS-ORD - 48
               COMPUTE WS-ACC = (WS-REM * 10) + WS-VAL
               DIVIDE WS-ACC BY 97 GIVING WS-Q REMAINDER WS-REM
           ELSE
               COMPUTE WS-VAL = WS-ORD - 55
               COMPUTE WS-ACC = (WS-REM * 100) + WS-VAL
               DIVIDE WS-ACC BY 97 GIVING WS-Q REMAINDER WS-REM
           END-IF.
