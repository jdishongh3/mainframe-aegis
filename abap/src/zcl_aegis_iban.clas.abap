CLASS zcl_aegis_iban DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    CLASS-METHODS validate
      IMPORTING iv_iban         TYPE string
      RETURNING VALUE(rv_valid) TYPE abap_bool.

    CLASS-METHODS compute_mod97
      IMPORTING iv_iban         TYPE string
      RETURNING VALUE(rv_mod97) TYPE i.

ENDCLASS.

CLASS zcl_aegis_iban IMPLEMENTATION.

  METHOD compute_mod97.
    DATA: lv_clean TYPE string,
          lv_len   TYPE i,
          lv_i     TYPE i,
          lv_ch    TYPE c LENGTH 1,
          lv_x1    TYPE x LENGTH 1,
          lv_ord   TYPE i,
          lv_val   TYPE i,
          lv_rearr TYPE string,
          lv_raw   TYPE xstring.

    rv_mod97 = 99.
    lv_clean = iv_iban.
    CONDENSE lv_clean NO-GAPS.
    lv_len = strlen( lv_clean ).
    IF lv_len < 15 OR lv_len > 34.
      RETURN.
    ENDIF.

    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( lv_clean ).
    IF xstrlen( lv_raw ) <> lv_len.
      RETURN.
    ENDIF.

    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF lv_i < 2.
        IF lv_ord < 65 OR lv_ord > 90.
          RETURN.
        ENDIF.
      ELSEIF lv_i < 4.
        IF lv_ord < 48 OR lv_ord > 57.
          RETURN.
        ENDIF.
      ELSE.
        IF NOT ( ( lv_ord >= 48 AND lv_ord <= 57 ) OR ( lv_ord >= 65 AND lv_ord <= 90 ) ).
          RETURN.
        ENDIF.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.

    " ISO 13616 valid check-digit range is 02..98 (reject 00, 01, 99)
    DATA(lv_cd) = CONV i( lv_clean+2(2) ).
    IF lv_cd < 2 OR lv_cd > 98.
      RETURN.
    ENDIF.

    lv_rearr = lv_clean+4 && lv_clean(4).
    lv_raw = zcl_aegis_crypto=>ascii_to_xstring( lv_rearr ).

    rv_mod97 = 0.
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_x1 = lv_raw+lv_i(1).
      lv_ord = lv_x1.
      IF lv_ord >= 48 AND lv_ord <= 57.
        lv_val = lv_ord - 48.
        rv_mod97 = ( ( rv_mod97 * 10 ) + lv_val ) MOD 97.
      ELSE.
        lv_val = lv_ord - 55.
        rv_mod97 = ( ( rv_mod97 * 100 ) + lv_val ) MOD 97.
      ENDIF.
      lv_i = lv_i + 1.
    ENDWHILE.
  ENDMETHOD.

  METHOD validate.
    IF compute_mod97( iv_iban ) = 1.
      rv_valid = abap_true.
    ELSE.
      rv_valid = abap_false.
    ENDIF.
  ENDMETHOD.

ENDCLASS.
