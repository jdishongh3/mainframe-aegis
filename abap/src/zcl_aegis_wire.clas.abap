CLASS zcl_aegis_wire DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    CLASS-METHODS pad_right
      IMPORTING iv_text       TYPE string
                iv_len        TYPE i
      RETURNING VALUE(rv_out) TYPE string.

    CLASS-METHODS pad_zero
      IMPORTING iv_num        TYPE int8
                iv_len        TYPE i
      RETURNING VALUE(rv_out) TYPE string.

    CLASS-METHODS seal_proposal
      IMPORTING is_proposal      TYPE zif_aegis_types=>ty_sap_proposal
                iv_prev_chain    TYPE c
                iv_wire_key      TYPE string
      RETURNING VALUE(rs_result) TYPE zif_aegis_types=>ty_wire_result.

    CLASS-METHODS build_raw_signed_frame
      IMPORTING is_proposal     TYPE zif_aegis_types=>ty_sap_proposal
                iv_memo_17      TYPE string
                iv_prev_chain   TYPE c
                iv_wire_key     TYPE string
      RETURNING VALUE(rv_frame) TYPE string.

    CLASS-METHODS verify_receipt
      IMPORTING iv_receipt_line   TYPE string
                iv_rcpt_key       TYPE string
      RETURNING VALUE(rs_verdict) TYPE zif_aegis_types=>ty_receipt_verdict.

ENDCLASS.

CLASS zcl_aegis_wire IMPLEMENTATION.

  METHOD pad_right.
    DATA: lv_cur TYPE i,
          lv_rem TYPE i.
    rv_out = iv_text.
    lv_cur = strlen( rv_out ).
    IF lv_cur > iv_len.
      rv_out = rv_out(iv_len).
      RETURN.
    ENDIF.
    lv_rem = iv_len - lv_cur.
    DO lv_rem TIMES.
      rv_out = rv_out && ` `.
    ENDDO.
  ENDMETHOD.

  METHOD pad_zero.
    DATA: lv_s   TYPE string,
          lv_cur TYPE i,
          lv_rem TYPE i.
    lv_s = |{ iv_num }|.
    CONDENSE lv_s NO-GAPS.
    lv_cur = strlen( lv_s ).
    IF lv_cur > iv_len.
      rv_out = lv_s(iv_len).
      RETURN.
    ENDIF.
    rv_out = lv_s.
    lv_rem = iv_len - lv_cur.
    DO lv_rem TIMES.
      rv_out = `0` && rv_out.
    ENDDO.
  ENDMETHOD.

  METHOD build_raw_signed_frame.
    DATA: lv_payload TYPE string,
          lv_hmac    TYPE string,
          lv_approv  TYPE string,
          lv_prev16  TYPE string.

    lv_approv = is_proposal-approver.
    IF lv_approv IS INITIAL.
      lv_approv = 'NONE'.
    ENDIF.
    lv_prev16 = iv_prev_chain.

    " Exact 192-byte fixed-width layout matching cobol/copybooks/AEGIS-WIRE.cpy
    lv_payload =
        pad_right( iv_text = CONV string( zif_aegis_types=>c_wire_magic ) iv_len = 6 )
     && pad_zero(  iv_num  = CONV int8( is_proposal-seq_no )              iv_len = 8 )
     && pad_right( iv_text = is_proposal-nonce                            iv_len = 16 )
     && pad_right( iv_text = CONV string( is_proposal-post_date )         iv_len = 8 )
     && pad_right( iv_text = is_proposal-sap_doc_type                     iv_len = 8 )
     && pad_right( iv_text = CONV string( is_proposal-plane )             iv_len = 1 )
     && pad_zero(  iv_num  = CONV int8( is_proposal-tier )                iv_len = 1 )
     && pad_right( iv_text = is_proposal-actor_id                         iv_len = 12 )
     && pad_right( iv_text = is_proposal-debit_acct                       iv_len = 12 )
     && pad_right( iv_text = is_proposal-credit_acct                      iv_len = 12 )
     && pad_right( iv_text = is_proposal-benef_iban                       iv_len = 34 )
     && pad_right( iv_text = CONV string( is_proposal-currency )          iv_len = 3 )
     && pad_zero(  iv_num  = is_proposal-debit_cents                      iv_len = 15 )
     && pad_zero(  iv_num  = is_proposal-credit_cents                     iv_len = 15 )
     && pad_right( iv_text = lv_approv                                    iv_len = 8 )
     && pad_right( iv_text = iv_memo_17                                   iv_len = 17 )
     && pad_right( iv_text = lv_prev16                                    iv_len = 16 ).

    lv_hmac = zcl_aegis_crypto=>hmac_sha256_hex(
      iv_key     = iv_wire_key
      iv_message = lv_payload ).

    rv_frame = lv_payload && lv_hmac.
  ENDMETHOD.

  METHOD seal_proposal.
    DATA: ls_air   TYPE zif_aegis_types=>ty_airlock_result,
          ls_sod   TYPE zif_aegis_types=>ty_sod_result,
          lv_frame TYPE string,
          lv_fhash TYPE string.

    rs_result-sealed = abap_false.

    " Step 1: Room-1 -> Room-2 Semantic Bandwidth Starvation Airlock
    ls_air = zcl_aegis_airlock=>inspect_memo( is_proposal-raw_memo ).
    IF ls_air-passed = abap_false.
      rs_result-reason_code = ls_air-reason_code.
      rs_result-detail = ls_air-detail.
      RETURN.
    ENDIF.

    " Step 2: SAP SoD Matrix, Four-Plane Commit Authority, GL Balance & IBAN
    ls_sod = zcl_aegis_sod_guard=>evaluate( is_proposal ).
    IF ls_sod-allowed = abap_false.
      rs_result-reason_code = ls_sod-reason_code.
      rs_result-detail = ls_sod-detail.
      RETURN.
    ENDIF.

    " Step 3: Canonical 256-Byte Copybook Wire Serialization + Pure-ABAP HMAC-SHA256
    lv_frame = build_raw_signed_frame(
      is_proposal   = is_proposal
      iv_memo_17    = CONV string( ls_air-sanitized )
      iv_prev_chain = iv_prev_chain
      iv_wire_key   = iv_wire_key ).

    lv_fhash = zcl_aegis_crypto=>sha256_hex( lv_frame ).

    rs_result-sealed = abap_true.
    rs_result-reason_code = 'SEALED_OK'.
    rs_result-detail = '256-byte wire frame sealed with Pure-ABAP FIPS 180-4 HMAC-SHA256'.
    rs_result-wire_frame = lv_frame.
    rs_result-frame_hash = lv_fhash.
    rs_result-next_chain = lv_fhash(16).
  ENDMETHOD.

  METHOD verify_receipt.
    DATA: lv_payload  TYPE string,
          lv_tag      TYPE string,
          lv_expected TYPE string,
          lv_magic    TYPE string,
          lv_amt_str  TYPE string,
          lv_dr_str   TYPE string,
          lv_cr_str   TYPE string.

    rs_verdict-authentic = abap_false.
    rs_verdict-balanced = abap_false.

    IF strlen( iv_receipt_line ) <> 192.
      rs_verdict-reason_code = 'E_LEN'.
      rs_verdict-detail = |Invalid receipt frame length ({ strlen( iv_receipt_line ) } <> 192)|.
      RETURN.
    ENDIF.

    lv_magic = iv_receipt_line+0(6).
    IF lv_magic <> zif_aegis_types=>c_rcpt_magic.
      rs_verdict-reason_code = 'E_MAGIC'.
      rs_verdict-detail = 'Invalid mainframe receipt magic header'.
      RETURN.
    ENDIF.

    lv_payload = iv_receipt_line+0(128).
    lv_tag     = iv_receipt_line+128(64).

    lv_expected = zcl_aegis_crypto=>hmac_sha256_hex(
      iv_key     = iv_rcpt_key
      iv_message = lv_payload ).

    IF zcl_aegis_crypto=>const_time_equal( iv_a = lv_expected iv_b = lv_tag ) = abap_false.
      rs_verdict-reason_code = 'E_RCPT_HMAC'.
      rs_verdict-detail = 'ATK-12 BLOCKED: Forged or tampered mainframe settlement receipt HMAC mismatch'.
      RETURN.
    ENDIF.

    rs_verdict-seq_no      = iv_receipt_line+6(8).
    rs_verdict-nonce       = iv_receipt_line+14(16).
    rs_verdict-status      = iv_receipt_line+30(8).
    rs_verdict-reason_code = iv_receipt_line+38(8).
    lv_amt_str             = iv_receipt_line+46(15).
    lv_dr_str              = iv_receipt_line+61(15).
    lv_cr_str              = iv_receipt_line+76(15).
    rs_verdict-chain_head  = iv_receipt_line+112(16).

    rs_verdict-posted_cents = CONV int8( lv_amt_str ).
    rs_verdict-ledger_dr    = CONV int8( lv_dr_str ).
    rs_verdict-ledger_cr    = CONV int8( lv_cr_str ).
    IF rs_verdict-ledger_dr = rs_verdict-ledger_cr.
      rs_verdict-balanced = abap_true.
    ENDIF.

    rs_verdict-authentic = abap_true.
    rs_verdict-detail = 'COBOL mainframe receipt HMAC-SHA256 verified bit-for-bit in Pure ABAP'.
  ENDMETHOD.

ENDCLASS.
