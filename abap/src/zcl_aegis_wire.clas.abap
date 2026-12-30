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

    CLASS-METHODS verify_receipt_batch
      IMPORTING it_receipt_lines  TYPE zif_aegis_types=>ty_str_tab
                iv_rcpt_key       TYPE string
                iv_init_chain     TYPE string DEFAULT '0000000000000000'
                iv_init_dr        TYPE int8 DEFAULT 0
      RETURNING VALUE(rs_verdict) TYPE zif_aegis_types=>ty_batch_verdict.

  PRIVATE SECTION.
    CLASS-METHODS is_printable_ascii
      IMPORTING iv_text      TYPE string
      RETURNING VALUE(rv_ok) TYPE abap_bool.

    CLASS-METHODS is_ascii_digits
      IMPORTING iv_text      TYPE string
      RETURNING VALUE(rv_ok) TYPE abap_bool.

    CLASS-METHODS is_upper_hex
      IMPORTING iv_text      TYPE string
      RETURNING VALUE(rv_ok) TYPE abap_bool.

    CLASS-METHODS is_upper_alpha
      IMPORTING iv_text      TYPE string
      RETURNING VALUE(rv_ok) TYPE abap_bool.

    CLASS-METHODS is_valid_post_date
      IMPORTING iv_date      TYPE string
      RETURNING VALUE(rv_ok) TYPE abap_bool.

ENDCLASS.

CLASS zcl_aegis_wire IMPLEMENTATION.

  METHOD is_printable_ascii.
    DATA: lv_raw TYPE xstring,
          lv_len TYPE i,
          lv_i   TYPE i,
          lv_x1  TYPE x LENGTH 1,
          lv_ord TYPE i.
    rv_ok = abap_false.
    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( iv_text ).
    lv_len = xstrlen( lv_raw ).
    IF xstrlen( lv_raw ) <> strlen( iv_text ).
      RETURN.
    ENDIF.
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF lv_ord < 32 OR lv_ord > 126.
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD is_ascii_digits.
    DATA: lv_raw TYPE xstring,
          lv_len TYPE i,
          lv_i   TYPE i,
          lv_x1  TYPE x LENGTH 1,
          lv_ord TYPE i.
    rv_ok = abap_false.
    IF iv_text IS INITIAL.
      RETURN.
    ENDIF.
    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( iv_text ).
    lv_len = xstrlen( lv_raw ).
    IF xstrlen( lv_raw ) <> strlen( iv_text ).
      RETURN.
    ENDIF.
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF lv_ord < 48 OR lv_ord > 57.
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD is_upper_hex.
    DATA: lv_raw TYPE xstring,
          lv_len TYPE i,
          lv_i   TYPE i,
          lv_x1  TYPE x LENGTH 1,
          lv_ord TYPE i.
    rv_ok = abap_false.
    IF iv_text IS INITIAL.
      RETURN.
    ENDIF.
    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( iv_text ).
    lv_len = xstrlen( lv_raw ).
    IF xstrlen( lv_raw ) <> strlen( iv_text ).
      RETURN.
    ENDIF.
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF NOT ( ( lv_ord >= 48 AND lv_ord <= 57 )
            OR ( lv_ord >= 65 AND lv_ord <= 70 ) ).
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD is_upper_alpha.
    DATA: lv_raw TYPE xstring,
          lv_len TYPE i,
          lv_i   TYPE i,
          lv_x1  TYPE x LENGTH 1,
          lv_ord TYPE i.
    rv_ok = abap_false.
    IF iv_text IS INITIAL.
      RETURN.
    ENDIF.
    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( iv_text ).
    lv_len = xstrlen( lv_raw ).
    IF xstrlen( lv_raw ) <> strlen( iv_text ).
      RETURN.
    ENDIF.
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF lv_ord < 65 OR lv_ord > 90.
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD is_valid_post_date.
    DATA: lv_yyyy TYPE i,
          lv_mm   TYPE i,
          lv_dd   TYPE i.
    rv_ok = abap_false.
    IF strlen( iv_date ) <> 8 OR is_ascii_digits( iv_date ) = abap_false.
      RETURN.
    ENDIF.
    lv_yyyy = CONV i( iv_date+0(4) ).
    lv_mm   = CONV i( iv_date+4(2) ).
    lv_dd   = CONV i( iv_date+6(2) ).
    IF lv_yyyy < 1970 OR lv_mm < 1 OR lv_mm > 12 OR lv_dd < 1 OR lv_dd > 31.
      RETURN.
    ENDIF.
    rv_ok = abap_true.
  ENDMETHOD.

  METHOD pad_right.
    DATA: lv_cur TYPE i,
          lv_rem TYPE i.
    IF iv_len <= 0.
      CLEAR rv_out.
      RETURN.
    ENDIF.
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
    CLEAR rv_out.
    IF iv_len <= 0.
      RETURN.
    ENDIF.
    IF iv_num < 0.
      DO iv_len TIMES.
        rv_out = rv_out && `0`.
      ENDDO.
      RETURN.
    ENDIF.
    lv_s = |{ iv_num }|.
    CONDENSE lv_s NO-GAPS.
    lv_cur = strlen( lv_s ).
    IF lv_cur > iv_len.
      DO iv_len TIMES.
        rv_out = rv_out && `9`.
      ENDDO.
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
    DATA: ls_air       TYPE zif_aegis_types=>ty_airlock_result,
          ls_sod       TYPE zif_aegis_types=>ty_sod_result,
          ls_norm      TYPE zif_aegis_types=>ty_sap_proposal,
          lv_nonce_trm TYPE string,
          lv_post_date TYPE string,
          lv_currency  TYPE string,
          lv_prev16    TYPE string,
          lv_frame     TYPE string,
          lv_fhash     TYPE string.

    rs_result-sealed = abap_false.

    IF iv_wire_key IS INITIAL.
      rs_result-reason_code = 'E_KEY'.
      rs_result-detail = 'Wire HMAC key cannot be empty'.
      RETURN.
    ENDIF.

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

    " Step 2b: Strict Copybook Wire-Field ASCII, Domain & Width Validation
    lv_nonce_trm = is_proposal-nonce.
    CONDENSE lv_nonce_trm NO-GAPS.
    lv_post_date = CONV string( is_proposal-post_date ).
    lv_currency  = CONV string( is_proposal-currency ).
    lv_prev16    = CONV string( iv_prev_chain ).

    IF is_proposal-seq_no < 1 OR is_proposal-seq_no > 99999999
       OR lv_nonce_trm IS INITIAL
       OR strlen( is_proposal-nonce ) > 16
       OR is_valid_post_date( lv_post_date ) = abap_false
       OR strlen( lv_currency ) <> 3
       OR is_upper_alpha( lv_currency ) = abap_false
       OR strlen( lv_prev16 ) <> 16
       OR is_upper_hex( lv_prev16 ) = abap_false
       OR is_printable_ascii( is_proposal-nonce ) = abap_false
       OR is_printable_ascii( is_proposal-sap_doc_type ) = abap_false
       OR is_printable_ascii( is_proposal-actor_id ) = abap_false
       OR is_printable_ascii( is_proposal-debit_acct ) = abap_false
       OR is_printable_ascii( is_proposal-credit_acct ) = abap_false
       OR is_printable_ascii( is_proposal-approver ) = abap_false.
      rs_result-reason_code = 'E_WIRE_FIELD'.
      rs_result-detail = 'Wire field failed strict printable-ASCII, domain, or Copybook width validation'.
      RETURN.
    ENDIF.

    " Canonicalize accounts, doc_type, IBAN & plane for exact ABAP <-> COBOL parity
    ls_norm = is_proposal.
    ls_norm-debit_acct = to_upper( is_proposal-debit_acct ).
    CONDENSE ls_norm-debit_acct NO-GAPS.
    ls_norm-credit_acct = to_upper( is_proposal-credit_acct ).
    CONDENSE ls_norm-credit_acct NO-GAPS.
    ls_norm-sap_doc_type = to_upper( is_proposal-sap_doc_type ).
    CONDENSE ls_norm-sap_doc_type NO-GAPS.
    CONDENSE ls_norm-benef_iban NO-GAPS.
    ls_norm-plane = to_upper( CONV string( is_proposal-plane ) ).

    " Step 3: Canonical 256-Byte Copybook Wire Serialization + Pure-ABAP HMAC-SHA256
    lv_frame = build_raw_signed_frame(
      is_proposal   = ls_norm
      iv_memo_17    = CONV string( ls_air-sanitized )
      iv_prev_chain = iv_prev_chain
      iv_wire_key   = iv_wire_key ).

    IF xstrlen( zcl_aegis_crypto=>ascii_to_xstring( lv_frame ) ) <> 256.
      rs_result-reason_code = 'E_WIRE_LEN'.
      rs_result-detail = 'Serialized wire frame is not exactly 256 ASCII bytes'.
      RETURN.
    ENDIF.

    lv_fhash = zcl_aegis_crypto=>sha256_hex( lv_frame ).

    rs_result-sealed = abap_true.
    rs_result-reason_code = 'SEALED_OK'.
    rs_result-detail = '256-byte wire frame sealed with Pure-ABAP FIPS 180-4 HMAC-SHA256'.
    rs_result-wire_frame = lv_frame.
    rs_result-frame_hash = lv_fhash.
    rs_result-next_chain = lv_fhash(16).
  ENDMETHOD.

  METHOD verify_receipt.
    DATA: lv_payload   TYPE string,
          lv_tag       TYPE string,
          lv_expected  TYPE string,
          lv_magic     TYPE string,
          lv_seq_str   TYPE string,
          lv_stat_str  TYPE string,
          lv_stat_trim TYPE string,
          lv_amt_str   TYPE string,
          lv_dr_str    TYPE string,
          lv_cr_str    TYPE string,
          lv_hash_pfx  TYPE string,
          lv_hash_hex  TYPE string,
          lv_chain_hex TYPE string,
          lv_raw       TYPE xstring.

    rs_verdict-authentic = abap_false.
    rs_verdict-balanced = abap_false.

    IF iv_rcpt_key IS INITIAL.
      rs_verdict-reason_code = 'E_KEY'.
      rs_verdict-detail = 'Receipt HMAC key cannot be empty'.
      RETURN.
    ENDIF.

    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( iv_receipt_line ).
    IF strlen( iv_receipt_line ) <> 192 OR xstrlen( lv_raw ) <> 192.
      rs_verdict-reason_code = 'E_LEN'.
      rs_verdict-detail = |Invalid receipt frame byte length ({ xstrlen( lv_raw ) } <> 192)|.
      RETURN.
    ENDIF.

    IF is_printable_ascii( iv_receipt_line ) = abap_false.
      rs_verdict-reason_code = 'E_EBCDIC'.
      rs_verdict-detail = 'Receipt frame contains control or non-ASCII byte'.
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

    lv_seq_str  = iv_receipt_line+6(8).
    lv_stat_str = iv_receipt_line+30(8).
    lv_amt_str  = iv_receipt_line+46(15).
    lv_dr_str   = iv_receipt_line+61(15).
    lv_cr_str    = iv_receipt_line+76(15).
    lv_hash_pfx  = iv_receipt_line+91(6).
    lv_hash_hex  = iv_receipt_line+97(15).
    lv_chain_hex = iv_receipt_line+112(16).

    IF is_ascii_digits( lv_seq_str ) = abap_false
       OR is_ascii_digits( lv_amt_str ) = abap_false
       OR is_ascii_digits( lv_dr_str ) = abap_false
       OR is_ascii_digits( lv_cr_str ) = abap_false.
      rs_verdict-reason_code = 'E_NUMERIC'.
      rs_verdict-detail = 'Non-numeric counter or COMP-3 amount field in receipt payload'.
      RETURN.
    ENDIF.

    lv_stat_trim = lv_stat_str.
    CONDENSE lv_stat_trim NO-GAPS.
    IF lv_stat_trim <> 'POSTED' AND lv_stat_trim <> 'REJECTED'.
      rs_verdict-reason_code = 'E_STATUS'.
      rs_verdict-detail = 'Unrecognized receipt settlement status'.
      RETURN.
    ENDIF.

    IF lv_hash_pfx <> 'CHAIN:'
       OR is_upper_hex( lv_hash_hex ) = abap_false
       OR is_upper_hex( lv_chain_hex ) = abap_false.
      rs_verdict-reason_code = 'E_HASH'.
      rs_verdict-detail = 'Receipt ledger state hash or chain_head failed hex format validation'.
      RETURN.
    ENDIF.

    rs_verdict-seq_no      = lv_seq_str.
    rs_verdict-nonce       = iv_receipt_line+14(16).
    rs_verdict-status      = lv_stat_str.
    rs_verdict-reason_code = iv_receipt_line+38(8).
    rs_verdict-chain_head  = lv_chain_hex.

    rs_verdict-posted_cents = CONV int8( lv_amt_str ).
    rs_verdict-ledger_dr    = CONV int8( lv_dr_str ).
    rs_verdict-ledger_cr    = CONV int8( lv_cr_str ).
    IF ( lv_stat_trim = 'REJECTED' AND rs_verdict-posted_cents <> 0 )
       OR ( lv_stat_trim = 'POSTED' AND rs_verdict-posted_cents <= 0 ).
      rs_verdict-reason_code = 'E_STATUS'.
      rs_verdict-detail = 'Receipt status contradicts posted_cents amount'.
      RETURN.
    ENDIF.
    IF rs_verdict-ledger_dr = rs_verdict-ledger_cr.
      rs_verdict-balanced = abap_true.
    ENDIF.

    rs_verdict-authentic = abap_true.
    rs_verdict-detail = 'COBOL mainframe receipt HMAC-SHA256 verified bit-for-bit in Pure ABAP'.
  ENDMETHOD.

  METHOD verify_receipt_batch.
    DATA: lv_line          TYPE string,
          ls_v             TYPE zif_aegis_types=>ty_receipt_verdict,
          lv_prev_dr       TYPE int8,
          lv_prev_cr       TYPE int8,
          lv_prev_seq      TYPE i VALUE 0,
          lv_cur_seq       TYPE i,
          lv_prev_chain    TYPE string,
          lv_stat_trim     TYPE string,
          lv_rc_trim       TYPE string,
          lv_nonce_norm    TYPE string,
          lt_posted_nonces TYPE SORTED TABLE OF string WITH UNIQUE KEY table_line.

    rs_verdict-valid = abap_false.
    rs_verdict-total_count = 0.
    rs_verdict-posted_count = 0.
    rs_verdict-reject_count = 0.

    IF lines( it_receipt_lines ) = 0.
      rs_verdict-reason_code = 'E_EMPTY_BATCH'.
      rs_verdict-detail = 'Receipt batch cannot be empty'.
      RETURN.
    ENDIF.

    IF iv_init_dr < 0 OR strlen( iv_init_chain ) <> 16 OR is_upper_hex( iv_init_chain ) = abap_false.
      rs_verdict-reason_code = 'E_INIT_STATE'.
      rs_verdict-detail = 'Invalid initial batch ledger DR or chain_head'.
      RETURN.
    ENDIF.

    lv_prev_dr = iv_init_dr.
    lv_prev_cr = iv_init_dr.
    lv_prev_chain = iv_init_chain.

    LOOP AT it_receipt_lines INTO lv_line.
      rs_verdict-total_count = rs_verdict-total_count + 1.
      ls_v = verify_receipt(
        iv_receipt_line = lv_line
        iv_rcpt_key     = iv_rcpt_key ).
      IF ls_v-authentic = abap_false OR ls_v-balanced = abap_false.
        rs_verdict-reason_code = ls_v-reason_code.
        rs_verdict-detail = ls_v-detail.
        RETURN.
      ENDIF.

      lv_stat_trim = ls_v-status.
      CONDENSE lv_stat_trim NO-GAPS.
      lv_rc_trim = ls_v-reason_code.
      CONDENSE lv_rc_trim NO-GAPS.
      lv_cur_seq = CONV i( ls_v-seq_no ).

      IF lv_stat_trim = 'POSTED'.
        IF lv_rc_trim <> 'OK_0000'.
          rs_verdict-reason_code = 'E_STATUS'.
          rs_verdict-detail = 'POSTED receipt must carry OK_0000 reason code'.
          RETURN.
        ENDIF.
        DATA(lv_exp_dr) = lv_prev_dr + ls_v-posted_cents.
        DATA(lv_exp_cr) = lv_prev_cr + ls_v-posted_cents.
        IF ls_v-posted_cents <= 0
           OR ls_v-ledger_dr <> lv_exp_dr
           OR ls_v-ledger_cr <> lv_exp_cr.
          rs_verdict-reason_code = 'E_GL_DELTA'.
          rs_verdict-detail = 'Receipt batch GL delta conservation mismatch on POSTED frame'.
          RETURN.
        ENDIF.
        IF lv_cur_seq <= lv_prev_seq OR ls_v-chain_head = lv_prev_chain.
          rs_verdict-reason_code = 'E_BATCH_CHAIN'.
          rs_verdict-detail = 'Receipt batch sequence or chain_head failed to advance on POSTED frame'.
          RETURN.
        ENDIF.
        lv_nonce_norm = to_upper( ls_v-nonce ).
        CONDENSE lv_nonce_norm NO-GAPS.
        INSERT lv_nonce_norm INTO TABLE lt_posted_nonces.
        IF sy-subrc <> 0.
          rs_verdict-reason_code = 'E_RCPT_REPLAY'.
          rs_verdict-detail = 'Duplicate POSTED receipt nonce detected in batch'.
          RETURN.
        ENDIF.
        lv_prev_dr = ls_v-ledger_dr.
        lv_prev_cr = ls_v-ledger_cr.
        lv_prev_seq = lv_cur_seq.
        lv_prev_chain = ls_v-chain_head.
        rs_verdict-posted_count = rs_verdict-posted_count + 1.
      ELSE.
        IF ls_v-posted_cents <> 0
           OR ls_v-ledger_dr <> lv_prev_dr
           OR ls_v-ledger_cr <> lv_prev_cr
           OR ls_v-chain_head <> lv_prev_chain.
          rs_verdict-reason_code = 'E_REJECT_DRIFT'.
          rs_verdict-detail = 'REJECTED receipt unexpectedly altered GL totals or chain_head'.
          RETURN.
        ENDIF.
        rs_verdict-reject_count = rs_verdict-reject_count + 1.
      ENDIF.
    ENDLOOP.

    rs_verdict-final_dr = lv_prev_dr.
    rs_verdict-final_cr = lv_prev_cr.
    rs_verdict-final_chain = lv_prev_chain.
    rs_verdict-valid = abap_true.
    rs_verdict-reason_code = 'BATCH_OK'.
    rs_verdict-detail = 'Full receipt batch HMAC, GL-delta conservation, chain progression & nonce uniqueness verified'.
  ENDMETHOD.

ENDCLASS.
