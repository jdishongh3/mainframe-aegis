      *================================================================*
      * AEGIS-RECEIPT.cpy — Canonical 192-Byte Settlement Receipt      *
      * Signed by Mainframe COBOL, Verified Bit-for-Bit by SAP ABAP    *
      * Total Size: 128-byte receipt payload + 64-byte HMAC-SHA256 hex *
      *================================================================*
       01  AEGIS-RECEIPT-FRAME.
           05  RC-SIGNED-PAYLOAD.
               10  RC-MAGIC            PIC X(06).
               10  RC-SEQ-NO           PIC 9(08).
               10  RC-NONCE            PIC X(16).
               10  RC-STATUS           PIC X(08).
               10  RC-REASON-CODE      PIC X(08).
               10  RC-POSTED-AMT       PIC 9(13)V99.
               10  RC-LEDGER-DR        PIC 9(13)V99.
               10  RC-LEDGER-CR        PIC 9(13)V99.
               10  RC-LEDGER-HASH      PIC X(21).
               10  RC-CHAIN-HEAD       PIC X(16).
           05  RC-HMAC-HEX             PIC X(64).
