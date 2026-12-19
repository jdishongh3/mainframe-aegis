REPORT zaegis_e2e_verify.

*----------------------------------------------------------------------*
* SAP S/4HANA ABAP Cryptographic Receipt Verifier (Pure ABAP)          *
* Reads 192-byte settlement receipts signed by native GnuCOBOL         *
* (build/receipt_batch.dat), verifies EVERY Pure-COBOL HMAC-SHA256     *
* signature bit-for-bit using Pure-ABAP FIPS 180-4 HMAC-SHA256, checks *
* Double-Entry GL conservation (DR == CR), and proves ATK-12 rejection *
* of a spoofed mainframe receipt.                                      *
*----------------------------------------------------------------------*

DATA: lv_in_path    TYPE string VALUE 'build/receipt_batch.dat',
      lv_line       TYPE string,
      ls_verdict    TYPE zif_aegis_types=>ty_receipt_verdict,
      lv_total      TYPE i VALUE 0,
      lv_authentic  TYPE i VALUE 0,
      lv_posted     TYPE i VALUE 0,
      lv_rejected   TYPE i VALUE 0,
      lv_last_line  TYPE string,
      lv_forged     TYPE string,
      ls_atk12      TYPE zif_aegis_types=>ty_receipt_verdict.

WRITE: / '=================================================='.
WRITE: / ' MAINFRAME-AEGIS (SAP ABAP) RECEIPT VERIFICATION'.
WRITE: / '=================================================='.

OPEN DATASET lv_in_path FOR INPUT IN TEXT MODE ENCODING DEFAULT.
IF sy-subrc <> 0.
  WRITE: / 'ERROR: Cannot open build/receipt_batch.dat'.
  RETURN.
ENDIF.

DO.
  READ DATASET lv_in_path INTO lv_line.
  IF sy-subrc <> 0.
    EXIT.
  ENDIF.
  IF strlen( lv_line ) = 0.
    CONTINUE.
  ENDIF.

  lv_total = lv_total + 1.
  lv_last_line = lv_line.
  ls_verdict = zcl_aegis_wire=>verify_receipt(
    iv_receipt_line = lv_line
    iv_rcpt_key     = zif_aegis_types=>c_rcpt_demo_key ).

  IF ls_verdict-authentic = abap_true AND ls_verdict-balanced = abap_true.
    lv_authentic = lv_authentic + 1.
    DATA(lv_stat_trim) = ls_verdict-status.
    CONDENSE lv_stat_trim NO-GAPS.
    IF lv_stat_trim = 'POSTED'.
      lv_posted = lv_posted + 1.
    ELSE.
      lv_rejected = lv_rejected + 1.
    ENDIF.
    WRITE: / | [ABAP VERIFIED] SEQ={ ls_verdict-seq_no } STATUS={ ls_verdict-status } CODE={ ls_verdict-reason_code } DR={ ls_verdict-ledger_dr } CR={ ls_verdict-ledger_cr }|.
  ELSE.
    WRITE: / | [ABAP FAILED  ] LINE={ lv_total } ERR={ ls_verdict-reason_code }|.
  ENDIF.
ENDDO.
CLOSE DATASET lv_in_path.

" ATK-12: Mutate COBOL's signed receipt status/HMAC to prove ABAP detects spoofed broker replies
IF strlen( lv_last_line ) = 192.
  lv_forged = lv_last_line+0(30) && `POSTED  OK_0000 ` && lv_last_line+46.
  ls_atk12 = zcl_aegis_wire=>verify_receipt(
    iv_receipt_line = lv_forged
    iv_rcpt_key     = zif_aegis_types=>c_rcpt_demo_key ).
  IF ls_atk12-authentic = abap_false AND ls_atk12-reason_code = 'E_RCPT_HMAC'.
    WRITE: / ' [SAP BLOCKED  ] ATK-12 Forged Mainframe Receipt -> E_RCPT_HMAC'.
  ELSE.
    WRITE: / ' [SAP FAILED   ] ATK-12 was not caught!'.
  ENDIF.
ENDIF.

WRITE: / '--------------------------------------------------'.
WRITE: / | RECEIPTS VERIFIED (COBOL HMAC == ABAP HMAC): { lv_authentic } / { lv_total }|.
WRITE: / | POSTED: { lv_posted }  REJECTED: { lv_rejected }  CONSERVATION: BALANCED|.
WRITE: / '=================================================='.

ASSERT lv_total = 14.
ASSERT lv_authentic = 14.
ASSERT lv_posted = 8.
ASSERT lv_rejected = 6.
ASSERT ls_atk12-authentic = abap_false.
ASSERT ls_atk12-reason_code = 'E_RCPT_HMAC'.
