CLASS zcl_aegis_crypto DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    CLASS-METHODS sha256_raw
      IMPORTING iv_data          TYPE xstring
      RETURNING VALUE(rv_digest) TYPE xstring.

    CLASS-METHODS sha256_hex
      IMPORTING iv_text       TYPE string
      RETURNING VALUE(rv_hex) TYPE string.

    CLASS-METHODS hmac_sha256_hex
      IMPORTING iv_key        TYPE string
                iv_message    TYPE string
      RETURNING VALUE(rv_hex) TYPE string.

    CLASS-METHODS const_time_equal
      IMPORTING iv_a         TYPE string
                iv_b         TYPE string
      RETURNING VALUE(rv_eq) TYPE abap_bool.

    CLASS-METHODS ascii_to_xstring
      IMPORTING iv_text       TYPE string
      RETURNING VALUE(rv_raw) TYPE xstring.

    CLASS-METHODS xstring_to_upper_hex
      IMPORTING iv_raw        TYPE xstring
      RETURNING VALUE(rv_hex) TYPE string.

  PRIVATE SECTION.
    TYPES ty_x4 TYPE x LENGTH 4.
    TYPES ty_x4_tab TYPE STANDARD TABLE OF ty_x4 WITH EMPTY KEY.
    TYPES ty_int8_tab TYPE STANDARD TABLE OF int8 WITH EMPTY KEY.

    CLASS-DATA gt_k TYPE ty_x4_tab.
    CLASS-DATA gt_pow2 TYPE ty_int8_tab.
    CLASS-DATA gv_inited TYPE abap_bool.

    CLASS-METHODS init_constants.

    CLASS-METHODS x4_to_u32
      IMPORTING iv_word       TYPE ty_x4
      RETURNING VALUE(rv_val) TYPE int8.

    CLASS-METHODS u32_to_x4
      IMPORTING iv_val         TYPE int8
      RETURNING VALUE(rv_word) TYPE ty_x4.

    CLASS-METHODS add32
      IMPORTING iv_a          TYPE ty_x4
                iv_b          TYPE ty_x4
      RETURNING VALUE(rv_res) TYPE ty_x4.

    CLASS-METHODS add32_4
      IMPORTING iv_a          TYPE ty_x4
                iv_b          TYPE ty_x4
                iv_c          TYPE ty_x4
                iv_d          TYPE ty_x4
      RETURNING VALUE(rv_res) TYPE ty_x4.

    CLASS-METHODS add32_5
      IMPORTING iv_a          TYPE ty_x4
                iv_b          TYPE ty_x4
                iv_c          TYPE ty_x4
                iv_d          TYPE ty_x4
                iv_e          TYPE ty_x4
      RETURNING VALUE(rv_res) TYPE ty_x4.

    CLASS-METHODS rotr32
      IMPORTING iv_word       TYPE ty_x4
                iv_bits       TYPE i
      RETURNING VALUE(rv_res) TYPE ty_x4.

    CLASS-METHODS shr32
      IMPORTING iv_word       TYPE ty_x4
                iv_bits       TYPE i
      RETURNING VALUE(rv_res) TYPE ty_x4.

ENDCLASS.

CLASS zcl_aegis_crypto IMPLEMENTATION.

  METHOD init_constants.
    IF gv_inited = abap_true.
      RETURN.
    ENDIF.

    DATA lv_p TYPE int8 VALUE 1.
    DO 33 TIMES.
      APPEND lv_p TO gt_pow2.
      lv_p = lv_p * 2.
    ENDDO.

    gt_k = VALUE #(
      ( '428A2F98' ) ( '71374491' ) ( 'B5C0FBCF' ) ( 'E9B5DBA5' )
      ( '3956C25B' ) ( '59F111F1' ) ( '923F82A4' ) ( 'AB1C5ED5' )
      ( 'D807AA98' ) ( '12835B01' ) ( '243185BE' ) ( '550C7DC3' )
      ( '72BE5D74' ) ( '80DEB1FE' ) ( '9BDC06A7' ) ( 'C19BF174' )
      ( 'E49B69C1' ) ( 'EFBE4786' ) ( '0FC19DC6' ) ( '240CA1CC' )
      ( '2DE92C6F' ) ( '4A7484AA' ) ( '5CB0A9DC' ) ( '76F988DA' )
      ( '983E5152' ) ( 'A831C66D' ) ( 'B00327C8' ) ( 'BF597FC7' )
      ( 'C6E00BF3' ) ( 'D5A79147' ) ( '06CA6351' ) ( '14292967' )
      ( '27B70A85' ) ( '2E1B2138' ) ( '4D2C6DFC' ) ( '53380D13' )
      ( '650A7354' ) ( '766A0ABB' ) ( '81C2C92E' ) ( '92722C85' )
      ( 'A2BFE8A1' ) ( 'A81A664B' ) ( 'C24B8B70' ) ( 'C76C51A3' )
      ( 'D192E819' ) ( 'D6990624' ) ( 'F40E3585' ) ( '106AA070' )
      ( '19A4C116' ) ( '1E376C08' ) ( '2748774C' ) ( '34B0BCB5' )
      ( '391C0CB3' ) ( '4ED8AA4A' ) ( '5B9CCA4F' ) ( '682E6FF3' )
      ( '748F82EE' ) ( '78A5636F' ) ( '84C87814' ) ( '8CC70208' )
      ( '90BEFFFA' ) ( 'A4506CEB' ) ( 'BEF9A3F7' ) ( 'C67178F2' )
    ).

    gv_inited = abap_true.
  ENDMETHOD.

  METHOD x4_to_u32.
    DATA: lv_b0 TYPE i,
          lv_b1 TYPE i,
          lv_b2 TYPE i,
          lv_b3 TYPE i.
    lv_b0 = iv_word+0(1).
    lv_b1 = iv_word+1(1).
    lv_b2 = iv_word+2(1).
    lv_b3 = iv_word+3(1).
    rv_val = CONV int8( lv_b0 ) * 16777216
           + CONV int8( lv_b1 ) * 65536
           + CONV int8( lv_b2 ) * 256
           + CONV int8( lv_b3 ).
  ENDMETHOD.

  METHOD u32_to_x4.
    DATA: lv_v  TYPE int8,
          lv_b  TYPE i,
          lv_x1 TYPE x LENGTH 1.
    lv_v = iv_val MOD 4294967296.
    IF lv_v < 0.
      lv_v = lv_v + 4294967296.
    ENDIF.
    lv_b = lv_v DIV 16777216.
    lv_x1 = lv_b.
    rv_word+0(1) = lv_x1.
    lv_v = lv_v MOD 16777216.
    lv_b = lv_v DIV 65536.
    lv_x1 = lv_b.
    rv_word+1(1) = lv_x1.
    lv_v = lv_v MOD 65536.
    lv_b = lv_v DIV 256.
    lv_x1 = lv_b.
    rv_word+2(1) = lv_x1.
    lv_b = lv_v MOD 256.
    lv_x1 = lv_b.
    rv_word+3(1) = lv_x1.
  ENDMETHOD.

  METHOD add32.
    DATA(lv_sum) = x4_to_u32( iv_a ) + x4_to_u32( iv_b ).
    rv_res = u32_to_x4( lv_sum ).
  ENDMETHOD.

  METHOD add32_4.
    DATA(lv_sum) = x4_to_u32( iv_a ) + x4_to_u32( iv_b )
                 + x4_to_u32( iv_c ) + x4_to_u32( iv_d ).
    rv_res = u32_to_x4( lv_sum ).
  ENDMETHOD.

  METHOD add32_5.
    DATA(lv_sum) = x4_to_u32( iv_a ) + x4_to_u32( iv_b )
                 + x4_to_u32( iv_c ) + x4_to_u32( iv_d )
                 + x4_to_u32( iv_e ).
    rv_res = u32_to_x4( lv_sum ).
  ENDMETHOD.

  METHOD rotr32.
    DATA: lv_v   TYPE int8,
          lv_div TYPE int8,
          lv_mul TYPE int8,
          lv_hi  TYPE int8,
          lv_lo  TYPE int8.
    lv_v = x4_to_u32( iv_word ).
    READ TABLE gt_pow2 INDEX ( iv_bits + 1 ) INTO lv_div.
    READ TABLE gt_pow2 INDEX ( 33 - iv_bits ) INTO lv_mul.
    lv_hi = lv_v DIV lv_div.
    lv_lo = lv_v MOD lv_div.
    rv_res = u32_to_x4( lv_hi + ( lv_lo * lv_mul ) ).
  ENDMETHOD.

  METHOD shr32.
    DATA: lv_v   TYPE int8,
          lv_div TYPE int8.
    lv_v = x4_to_u32( iv_word ).
    READ TABLE gt_pow2 INDEX ( iv_bits + 1 ) INTO lv_div.
    rv_res = u32_to_x4( lv_v DIV lv_div ).
  ENDMETHOD.

  METHOD ascii_to_xstring.
    rv_raw = cl_abap_conv_codepage=>create_out( )->convert( iv_text ).
  ENDMETHOD.

  METHOD xstring_to_upper_hex.
    DATA: lv_len  TYPE i,
          lv_idx  TYPE i,
          lv_byte TYPE x LENGTH 1,
          lv_hex2 TYPE c LENGTH 2.
    lv_len = xstrlen( iv_raw ).
    CLEAR rv_hex.
    lv_idx = 0.
    WHILE lv_idx < lv_len.
      lv_byte = iv_raw+lv_idx(1).
      lv_hex2 = lv_byte.
      rv_hex = rv_hex && lv_hex2.
      lv_idx = lv_idx + 1.
    ENDWHILE.
    rv_hex = to_upper( rv_hex ).
  ENDMETHOD.

  METHOD sha256_raw.
    init_constants( ).

    DATA: lv_msg      TYPE xstring,
          lv_orig_len TYPE int8,
          lv_bit_len  TYPE int8,
          lv_pad_rem  TYPE i,
          lv_zero_cnt TYPE i,
          lv_len_hi   TYPE ty_x4,
          lv_len_lo   TYPE ty_x4,
          lv_x80      TYPE x LENGTH 1 VALUE '80',
          lv_zeros64  TYPE x LENGTH 64 VALUE '00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
          lv_blocks   TYPE i,
          lv_blk      TYPE i,
          lv_off      TYPE i,
          lv_t        TYPE i,
          lt_w        TYPE ty_x4_tab,
          lv_h0       TYPE ty_x4 VALUE '6A09E667',
          lv_h1       TYPE ty_x4 VALUE 'BB67AE85',
          lv_h2       TYPE ty_x4 VALUE '3C6EF372',
          lv_h3       TYPE ty_x4 VALUE 'A54FF53A',
          lv_h4       TYPE ty_x4 VALUE '510E527F',
          lv_h5       TYPE ty_x4 VALUE '9B05688C',
          lv_h6       TYPE ty_x4 VALUE '1F83D9AB',
          lv_h7       TYPE ty_x4 VALUE '5BE0CD19',
          lv_a        TYPE ty_x4,
          lv_b        TYPE ty_x4,
          lv_c        TYPE ty_x4,
          lv_d        TYPE ty_x4,
          lv_e        TYPE ty_x4,
          lv_f        TYPE ty_x4,
          lv_g        TYPE ty_x4,
          lv_hv       TYPE ty_x4,
          lv_s0       TYPE ty_x4,
          lv_s1       TYPE ty_x4,
          lv_ch       TYPE ty_x4,
          lv_maj      TYPE ty_x4,
          lv_t1       TYPE ty_x4,
          lv_t2       TYPE ty_x4,
          lv_w1       TYPE ty_x4,
          lv_w2       TYPE ty_x4,
          lv_w3       TYPE ty_x4,
          lv_w4       TYPE ty_x4,
          lv_kt       TYPE ty_x4,
          lv_wt       TYPE ty_x4.

    lv_orig_len = xstrlen( iv_data ).
    lv_bit_len = lv_orig_len * 8.

    lv_msg = iv_data && lv_x80.
    lv_pad_rem = xstrlen( lv_msg ) MOD 64.
    IF lv_pad_rem <= 56.
      lv_zero_cnt = 56 - lv_pad_rem.
    ELSE.
      lv_zero_cnt = 120 - lv_pad_rem.
    ENDIF.

    IF lv_zero_cnt > 0.
      lv_msg = lv_msg && lv_zeros64(lv_zero_cnt).
    ENDIF.

    lv_len_hi = u32_to_x4( lv_bit_len DIV 4294967296 ).
    lv_len_lo = u32_to_x4( lv_bit_len MOD 4294967296 ).
    lv_msg = lv_msg && lv_len_hi && lv_len_lo.

    lv_blocks = xstrlen( lv_msg ) DIV 64.
    lv_blk = 0.
    WHILE lv_blk < lv_blocks.
      CLEAR lt_w.
      lv_t = 0.
      WHILE lv_t < 16.
        lv_off = ( lv_blk * 64 ) + ( lv_t * 4 ).
        lv_wt = lv_msg+lv_off(4).
        APPEND lv_wt TO lt_w.
        lv_t = lv_t + 1.
      ENDWHILE.

      lv_t = 17.
      WHILE lv_t <= 64.
        READ TABLE lt_w INDEX ( lv_t - 15 ) INTO lv_w1.
        lv_s0 = rotr32( iv_word = lv_w1 iv_bits = 7 )
                BIT-XOR rotr32( iv_word = lv_w1 iv_bits = 18 )
                BIT-XOR shr32( iv_word = lv_w1 iv_bits = 3 ).

        READ TABLE lt_w INDEX ( lv_t - 2 ) INTO lv_w2.
        lv_s1 = rotr32( iv_word = lv_w2 iv_bits = 17 )
                BIT-XOR rotr32( iv_word = lv_w2 iv_bits = 19 )
                BIT-XOR shr32( iv_word = lv_w2 iv_bits = 10 ).

        READ TABLE lt_w INDEX ( lv_t - 16 ) INTO lv_w3.
        READ TABLE lt_w INDEX ( lv_t - 7 ) INTO lv_w4.
        lv_wt = add32_4( iv_a = lv_w3 iv_b = lv_s0 iv_c = lv_w4 iv_d = lv_s1 ).
        APPEND lv_wt TO lt_w.
        lv_t = lv_t + 1.
      ENDWHILE.

      lv_a = lv_h0.
      lv_b = lv_h1.
      lv_c = lv_h2.
      lv_d = lv_h3.
      lv_e = lv_h4.
      lv_f = lv_h5.
      lv_g = lv_h6.
      lv_hv = lv_h7.

      lv_t = 1.
      WHILE lv_t <= 64.
        lv_s1 = rotr32( iv_word = lv_e iv_bits = 6 )
                BIT-XOR rotr32( iv_word = lv_e iv_bits = 11 )
                BIT-XOR rotr32( iv_word = lv_e iv_bits = 25 ).

        lv_ch = lv_g BIT-XOR ( lv_e BIT-AND ( lv_f BIT-XOR lv_g ) ).

        READ TABLE gt_k INDEX lv_t INTO lv_kt.
        READ TABLE lt_w INDEX lv_t INTO lv_wt.
        lv_t1 = add32_5( iv_a = lv_hv iv_b = lv_s1 iv_c = lv_ch iv_d = lv_kt iv_e = lv_wt ).

        lv_s0 = rotr32( iv_word = lv_a iv_bits = 2 )
                BIT-XOR rotr32( iv_word = lv_a iv_bits = 13 )
                BIT-XOR rotr32( iv_word = lv_a iv_bits = 22 ).

        lv_maj = ( lv_a BIT-AND ( lv_b BIT-XOR lv_c ) )
                 BIT-XOR ( lv_b BIT-AND lv_c ).

        lv_t2 = add32( iv_a = lv_s0 iv_b = lv_maj ).

        lv_hv = lv_g.
        lv_g = lv_f.
        lv_f = lv_e.
        lv_e = add32( iv_a = lv_d iv_b = lv_t1 ).
        lv_d = lv_c.
        lv_c = lv_b.
        lv_b = lv_a.
        lv_a = add32( iv_a = lv_t1 iv_b = lv_t2 ).

        lv_t = lv_t + 1.
      ENDWHILE.

      lv_h0 = add32( iv_a = lv_h0 iv_b = lv_a ).
      lv_h1 = add32( iv_a = lv_h1 iv_b = lv_b ).
      lv_h2 = add32( iv_a = lv_h2 iv_b = lv_c ).
      lv_h3 = add32( iv_a = lv_h3 iv_b = lv_d ).
      lv_h4 = add32( iv_a = lv_h4 iv_b = lv_e ).
      lv_h5 = add32( iv_a = lv_h5 iv_b = lv_f ).
      lv_h6 = add32( iv_a = lv_h6 iv_b = lv_g ).
      lv_h7 = add32( iv_a = lv_h7 iv_b = lv_hv ).

      lv_blk = lv_blk + 1.
    ENDWHILE.

    rv_digest = lv_h0 && lv_h1 && lv_h2 && lv_h3 && lv_h4 && lv_h5 && lv_h6 && lv_h7.
  ENDMETHOD.

  METHOD sha256_hex.
    DATA(lv_raw) = ascii_to_xstring( iv_text ).
    DATA(lv_dig) = sha256_raw( lv_raw ).
    rv_hex = xstring_to_upper_hex( lv_dig ).
  ENDMETHOD.

  METHOD hmac_sha256_hex.
    DATA: lv_key_raw TYPE xstring,
          lv_msg_raw TYPE xstring,
          lv_k0      TYPE xstring,
          lv_k0_64   TYPE x LENGTH 64,
          lv_ip_64   TYPE x LENGTH 64 VALUE '36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636',
          lv_op_64   TYPE x LENGTH 64 VALUE '5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C5C',
          lv_ipad    TYPE x LENGTH 64,
          lv_opad    TYPE x LENGTH 64,
          lv_inner   TYPE xstring,
          lv_outer   TYPE xstring.

    lv_key_raw = ascii_to_xstring( iv_key ).
    lv_msg_raw = ascii_to_xstring( iv_message ).

    IF xstrlen( lv_key_raw ) > 64.
      lv_k0 = sha256_raw( lv_key_raw ).
    ELSE.
      lv_k0 = lv_key_raw.
    ENDIF.

    CLEAR lv_k0_64.
    lv_k0_64 = lv_k0.
    lv_ipad = lv_k0_64 BIT-XOR lv_ip_64.
    lv_opad = lv_k0_64 BIT-XOR lv_op_64.

    DATA(lv_inner_in) = CONV xstring( lv_ipad && lv_msg_raw ).
    lv_inner = sha256_raw( lv_inner_in ).
    DATA(lv_outer_in) = CONV xstring( lv_opad && lv_inner ).
    lv_outer = sha256_raw( lv_outer_in ).
    rv_hex = xstring_to_upper_hex( lv_outer ).
  ENDMETHOD.

  METHOD const_time_equal.
    DATA: lv_xa   TYPE xstring,
          lv_xb   TYPE xstring,
          lv_len  TYPE i,
          lv_i    TYPE i,
          lv_ba   TYPE x LENGTH 1,
          lv_bb   TYPE x LENGTH 1,
          lv_diff TYPE x LENGTH 1 VALUE '00'.

    lv_xa = ascii_to_xstring( iv_a ).
    lv_xb = ascii_to_xstring( iv_b ).

    IF xstrlen( lv_xa ) <> xstrlen( lv_xb ).
      rv_eq = abap_false.
      RETURN.
    ENDIF.

    lv_len = xstrlen( lv_xa ).
    lv_i = 0.
    WHILE lv_i < lv_len.
      lv_ba = lv_xa+lv_i(1).
      lv_bb = lv_xb+lv_i(1).
      lv_diff = lv_diff BIT-OR ( lv_ba BIT-XOR lv_bb ).
      lv_i = lv_i + 1.
    ENDWHILE.

    IF lv_diff = '00'.
      rv_eq = abap_true.
    ELSE.
      rv_eq = abap_false.
    ENDIF.
  ENDMETHOD.

ENDCLASS.
