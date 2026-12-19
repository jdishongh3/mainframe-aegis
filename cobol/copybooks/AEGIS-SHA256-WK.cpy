      *================================================================*
      * AEGIS-SHA256-WK.cpy — Linkage Block for Pure-COBOL Crypto      *
      * Modes: "SHA " = FIPS 180-4 SHA-256                             *
      *        "HMAC" = RFC 2104 HMAC-SHA256                           *
      *        "CEQ " = Constant-Time 64-Hex Digest Comparison         *
      *================================================================*
       01  AEGIS-CRYPTO-BLK.
           05  AC-MODE                 PIC X(04).
           05  AC-MSG-LEN              PIC 9(04) COMP-5.
           05  AC-MSG-BUF              PIC X(512).
           05  AC-KEY-LEN              PIC 9(04) COMP-5.
           05  AC-KEY-BUF              PIC X(128).
           05  AC-DIGEST-HEX           PIC X(64).
           05  AC-CMP-HEX              PIC X(64).
           05  AC-CMP-EQUAL            PIC 9(01).
