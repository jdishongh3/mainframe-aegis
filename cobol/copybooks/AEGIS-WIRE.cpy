      *================================================================*
      * AEGIS-WIRE.cpy — Canonical 256-Byte Cross-Boundary Wire Frame  *
      * Shared bit-for-bit between SAP S/4HANA (ABAP) & z/OS (COBOL)   *
      * Total Size: 192-byte signed payload + 64-byte HMAC-SHA256 hex  *
      *================================================================*
       01  AEGIS-WIRE-FRAME.
           05  WF-SIGNED-PAYLOAD.
               10  WF-MAGIC            PIC X(06).
               10  WF-SEQ-NO           PIC 9(08).
               10  WF-NONCE            PIC X(16).
               10  WF-POST-DATE        PIC 9(08).
               10  WF-SAP-DOC-TYPE     PIC X(08).
               10  WF-PLANE            PIC X(01).
               10  WF-TIER             PIC 9(01).
               10  WF-ACTOR-ID         PIC X(12).
               10  WF-DEBIT-ACCT       PIC X(12).
               10  WF-CREDIT-ACCT      PIC X(12).
               10  WF-BENEF-IBAN       PIC X(34).
               10  WF-CURRENCY         PIC X(03).
               10  WF-DEBIT-AMT        PIC 9(13)V99.
               10  WF-CREDIT-AMT       PIC 9(13)V99.
               10  WF-APPROVER         PIC X(08).
               10  WF-MEMO-SAFE        PIC X(17).
               10  WF-PREV-CHAIN       PIC X(16).
           05  WF-HMAC-HEX             PIC X(64).
