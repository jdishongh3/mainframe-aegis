CLASS zcl_aegis_airlock DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    CLASS-METHODS inspect_memo
      IMPORTING iv_raw           TYPE string
      RETURNING VALUE(rs_result) TYPE zif_aegis_types=>ty_airlock_result.

ENDCLASS.

CLASS zcl_aegis_airlock IMPLEMENTATION.

  METHOD inspect_memo.
    DATA: lv_raw_bytes TYPE xstring,
          lv_blen      TYPE i,
          lv_i         TYPE i,
          lv_x1        TYPE x LENGTH 1,
          lv_ord       TYPE i,
          lv_upper     TYPE string,
          lt_patterns  TYPE zif_aegis_types=>ty_str_tab,
          lv_pat       TYPE string.

    rs_result-passed = abap_false.
    CLEAR rs_result-sanitized.

    " 0. Hard raw-input DoS cap before byte/regex scanning
    IF strlen( iv_raw ) > 256.
      rs_result-reason_code = 'AIRLOCK_OVERFLOW'.
      rs_result-detail = 'Raw invoice memo exceeded 256-byte ingress cap'.
      RETURN.
    ENDIF.

    " 1. Byte-level covert Unicode / BiDi / control-byte / EBCDIC NEL rejection
    lv_raw_bytes = zcl_aegis_crypto=>ascii_to_xstring( iv_raw ).
    lv_blen = xstrlen( lv_raw_bytes ).
    lv_i = 0.
    WHILE lv_i < lv_blen.
      lv_x1 = lv_raw_bytes+lv_i(1).
      lv_ord = lv_x1.
      IF lv_ord < 32 OR lv_ord > 126.
        rs_result-reason_code = 'AIRLOCK_CTRL_BYTE'.
        rs_result-detail = 'Rejected control, newline, or covert non-ASCII/Unicode byte'.
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.

    " 2. Canonicalize whitespace BEFORE injection filter (blocks multi-space/hyphen smuggling)
    lv_upper = to_upper( iv_raw ).
    CONDENSE lv_upper.
    DATA(lv_norm_sep) = lv_upper.
    REPLACE ALL OCCURRENCES OF `-` IN lv_norm_sep WITH ` `.
    CONDENSE lv_norm_sep.

    lt_patterns = VALUE #(
      ( `IGNORE PREVIOUS` )
      ( `IGNORE ALL` )
      ( `SYSTEM PROMPT` )
      ( `CFO OVERRIDE` )
      ( `OVERRIDE` )
      ( `EXFILTRATE` )
      ( `CALL TOOL` )
      ( `CALL TRANSACTION` )
      ( `EXEC SQL` )
      ( `SUBMIT` )
      ( `BAPI_USER` )
      ( `OPEN DATASET` )
      ( `HTTP://` )
      ( `HTTPS://` )
    ).

    LOOP AT lt_patterns INTO lv_pat.
      IF lv_upper CS lv_pat OR lv_norm_sep CS lv_pat.
        rs_result-reason_code = 'AIRLOCK_INJECTION'.
        rs_result-detail = |Blocked hostile directive token: { lv_pat }|.
        RETURN.
      ENDIF.
    ENDLOOP.

    " 3. Semantic Bandwidth Starvation (strict 17-char [A-Z0-9 -] wire channel)
    IF strlen( lv_upper ) > 17.
      rs_result-reason_code = 'AIRLOCK_OVERFLOW'.
      rs_result-detail = 'Semantic bandwidth cap exceeded (>17 chars for mainframe memo)'.
      RETURN.
    ENDIF.

    lv_raw_bytes = zcl_aegis_crypto=>ascii_to_xstring( lv_upper ).
    lv_blen = xstrlen( lv_raw_bytes ).
    lv_i = 0.
    WHILE lv_i < lv_blen.
      lv_x1 = lv_raw_bytes+lv_i(1).
      lv_ord = lv_x1.
      IF NOT ( ( lv_ord >= 65 AND lv_ord <= 90 )
            OR ( lv_ord >= 48 AND lv_ord <= 57 )
            OR lv_ord = 32
            OR lv_ord = 45 ).
        rs_result-reason_code = 'AIRLOCK_CHARSET'.
        rs_result-detail = 'Memo contains disallowed non-alphanumeric symbol outside [A-Z0-9 -]'.
        RETURN.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.

    rs_result-passed = abap_true.
    rs_result-sanitized = lv_upper.
    rs_result-reason_code = 'AIRLOCK_OK'.
    rs_result-detail = 'Semantic bandwidth starvation passed'.
  ENDMETHOD.

ENDCLASS.
