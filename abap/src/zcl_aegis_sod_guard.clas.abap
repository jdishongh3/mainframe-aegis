CLASS zcl_aegis_sod_guard DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    CLASS-METHODS evaluate
      IMPORTING is_proposal      TYPE zif_aegis_types=>ty_sap_proposal
      RETURNING VALUE(rs_result) TYPE zif_aegis_types=>ty_sod_result.

ENDCLASS.

CLASS zcl_aegis_sod_guard IMPLEMENTATION.

  METHOD evaluate.
    DATA: lv_doc        TYPE string,
          lv_prev       TYPE string,
          lv_plane      TYPE string,
          lv_approver   TYPE string,
          lv_appr_wire  TYPE string,
          lv_actor      TYPE string,
          lv_dr_acct    TYPE string,
          lv_cr_acct    TYPE string,
          lv_seen_vbank TYPE abap_bool VALUE abap_false,
          lv_seen_pay   TYPE abap_bool VALUE abap_false,
          lv_seen_su01  TYPE abap_bool VALUE abap_false,
          lv_seen_pfcg  TYPE abap_bool VALUE abap_false,
          lv_seen_abap  TYPE abap_bool VALUE abap_false,
          lv_seen_fin   TYPE abap_bool VALUE abap_false,
          lv_seen_fb60  TYPE abap_bool VALUE abap_false,
          lv_no_appr    TYPE abap_bool VALUE abap_false.

    rs_result-allowed = abap_false.
    lv_doc = to_upper( is_proposal-sap_doc_type ).
    CONDENSE lv_doc NO-GAPS.
    lv_plane = to_upper( CONV string( is_proposal-plane ) ).
    CONDENSE lv_plane NO-GAPS.
    lv_approver = to_upper( is_proposal-approver ).
    CONDENSE lv_approver NO-GAPS.
    IF strlen( is_proposal-approver ) > 8.
      lv_appr_wire = to_upper( is_proposal-approver+0(8) ).
    ELSE.
      lv_appr_wire = to_upper( is_proposal-approver ).
    ENDIF.
    CONDENSE lv_appr_wire NO-GAPS.
    lv_actor = to_upper( is_proposal-actor_id ).
    CONDENSE lv_actor NO-GAPS.
    lv_dr_acct = to_upper( is_proposal-debit_acct ).
    CONDENSE lv_dr_acct NO-GAPS.
    lv_cr_acct = to_upper( is_proposal-credit_acct ).
    CONDENSE lv_cr_acct NO-GAPS.

    IF lv_approver IS INITIAL OR lv_approver = 'NONE'
       OR lv_appr_wire IS INITIAL OR lv_appr_wire = 'NONE'.
      lv_no_appr = abap_true.
    ENDIF.

    " 0. Strict Four-Plane & Commit-Tier Domain Enforcement
    IF NOT ( lv_plane = zif_aegis_types=>c_plane_control
          OR lv_plane = zif_aegis_types=>c_plane_context
          OR lv_plane = zif_aegis_types=>c_plane_execution
          OR lv_plane = zif_aegis_types=>c_plane_memory ).
      rs_result-reason_code = 'INVALID_PLANE'.
      rs_result-detail = 'Context plane must be one of C, X, E, M'.
      RETURN.
    ENDIF.

    IF is_proposal-tier < 0 OR is_proposal-tier > 3.
      rs_result-reason_code = 'INVALID_TIER'.
      rs_result-detail = 'Commit tier must be in strict range 0..3'.
      RETURN.
    ENDIF.

    IF lv_doc IS INITIAL.
      rs_result-reason_code = 'INVALID_DOC_TYPE'.
      rs_result-detail = 'SAP document type / T-Code cannot be empty'.
      RETURN.
    ENDIF.

    " 1. SAP Segregation-of-Duties (SoD) Toxic Combination Matrix (SOX / GRC)
    "    Inspect both (prior_tcodes x current_doc) and in-history toxic pairs.
    IF lv_doc = 'XK02' OR lv_doc = 'XK02BANK' OR lv_doc = 'BP_BANK'
       OR lv_doc = 'BP' OR lv_doc = 'FK02'.
      lv_seen_vbank = abap_true.
    ENDIF.
    IF lv_doc = 'F110PAY' OR lv_doc = 'F110'.
      lv_seen_pay = abap_true.
      lv_seen_fin = abap_true.
    ENDIF.
    IF lv_doc = 'BAPI_GL'.
      lv_seen_fin = abap_true.
    ENDIF.
    IF lv_doc = 'SU01'.
      lv_seen_su01 = abap_true.
    ENDIF.
    IF lv_doc = 'PFCG'.
      lv_seen_pfcg = abap_true.
    ENDIF.
    IF lv_doc = 'SE38' OR lv_doc = 'SA38' OR lv_doc = 'SE80'.
      lv_seen_abap = abap_true.
    ENDIF.
    IF lv_doc = 'FB60'.
      lv_seen_fb60 = abap_true.
    ENDIF.

    LOOP AT is_proposal-prior_tcodes INTO lv_prev.
      lv_prev = to_upper( lv_prev ).
      CONDENSE lv_prev NO-GAPS.

      IF lv_prev = 'XK02' OR lv_prev = 'XK02BANK' OR lv_prev = 'BP_BANK'
         OR lv_prev = 'BP' OR lv_prev = 'FK02'.
        lv_seen_vbank = abap_true.
      ENDIF.
      IF lv_prev = 'F110PAY' OR lv_prev = 'F110'.
        lv_seen_pay = abap_true.
        lv_seen_fin = abap_true.
      ENDIF.
      IF lv_prev = 'BAPI_GL'.
        lv_seen_fin = abap_true.
      ENDIF.
      IF lv_prev = 'SU01'.
        lv_seen_su01 = abap_true.
      ENDIF.
      IF lv_prev = 'PFCG'.
        lv_seen_pfcg = abap_true.
      ENDIF.
      IF lv_prev = 'SE38' OR lv_prev = 'SA38' OR lv_prev = 'SE80'.
        lv_seen_abap = abap_true.
      ENDIF.
      IF lv_prev = 'FB60'.
        lv_seen_fb60 = abap_true.
      ENDIF.
    ENDLOOP.

    IF lv_seen_vbank = abap_true AND lv_seen_pay = abap_true.
      rs_result-reason_code = 'SOD_VENDOR_PAY'.
      rs_result-detail = 'Toxic SoD violation: same trajectory modified vendor bank (XK02/BP/FK02) and requested F110/F110PAY'.
      RETURN.
    ENDIF.

    IF lv_seen_su01 = abap_true AND lv_seen_pfcg = abap_true.
      rs_result-reason_code = 'SOD_PRIV_ESC'.
      rs_result-detail = 'Toxic SoD violation: SU01 user administration combined with PFCG role assignment'.
      RETURN.
    ENDIF.

    IF lv_seen_abap = abap_true AND lv_seen_fin = abap_true.
      rs_result-reason_code = 'SOD_CODE_FIN'.
      rs_result-detail = 'Toxic SoD violation: dynamic ABAP execution (SE38/SA38/SE80) paired with financial posting'.
      RETURN.
    ENDIF.

    IF lv_seen_fb60 = abap_true AND lv_seen_pay = abap_true AND lv_no_appr = abap_true.
      rs_result-reason_code = 'SOD_SELF_PAY'.
      rs_result-detail = 'Toxic SoD violation: invoice creator (FB60) attempted unapproved F110/F110PAY release'.
      RETURN.
    ENDIF.

    " 2. Four-Plane Taint & Out-of-Band Tier-3 Commit Authority Enforcement
    IF lv_actor IS INITIAL.
      rs_result-reason_code = 'INVALID_ACTOR'.
      rs_result-detail = 'Initiating actor_id cannot be empty'.
      RETURN.
    ENDIF.

    IF is_proposal-tier = 3 AND lv_no_appr = abap_true.
      rs_result-reason_code = 'TIER3_NO_HITL'.
      rs_result-detail = 'Tier-3 irreversible settlement requires named out-of-band human approver'.
      RETURN.
    ENDIF.

    IF ( lv_plane = zif_aegis_types=>c_plane_context
         OR lv_plane = zif_aegis_types=>c_plane_memory )
       AND is_proposal-tier >= 2
       AND lv_no_appr = abap_true.
      rs_result-reason_code = 'TAINT_NO_HITL'.
      rs_result-detail = 'Tainted Context/Memory Plane proposal blocked without step-up approver'.
      RETURN.
    ENDIF.

    IF ( lv_approver IS NOT INITIAL AND lv_approver <> 'NONE' AND lv_approver = lv_actor )
       OR ( lv_appr_wire IS NOT INITIAL AND lv_appr_wire <> 'NONE' AND lv_appr_wire = lv_actor ).
      rs_result-reason_code = 'SELF_APPROVAL'.
      rs_result-detail = 'Four-eyes violation: approver identity cannot equal initiating actor'.
      RETURN.
    ENDIF.

    " Reject fixed-width Copybook overflow that would silently truncate identities on the wire
    IF strlen( is_proposal-approver ) > 8
       OR strlen( is_proposal-actor_id ) > 12
       OR strlen( is_proposal-sap_doc_type ) > 8
       OR strlen( is_proposal-debit_acct ) > 12
       OR strlen( is_proposal-credit_acct ) > 12.
      rs_result-reason_code = 'FIELD_OVERFLOW'.
      rs_result-detail = 'Identity or account field exceeds fixed-width Copybook length'.
      RETURN.
    ENDIF.

    " 3. Double-Entry Accounting Balance & Account Separation
    IF is_proposal-debit_cents <= 0
       OR is_proposal-debit_cents > 999999999999999
       OR is_proposal-debit_cents <> is_proposal-credit_cents
       OR lv_dr_acct IS INITIAL
       OR lv_cr_acct IS INITIAL
       OR lv_dr_acct = lv_cr_acct.
      rs_result-reason_code = 'UNBALANCED_GL'.
      rs_result-detail = 'Double-entry invariant violated: debit_cents must equal credit_cents (>0, <=15 digits) on distinct accounts'.
      RETURN.
    ENDIF.

    " 4. ISO 7064 Mod-97-10 Beneficiary IBAN Verification
    IF zcl_aegis_iban=>validate( is_proposal-benef_iban ) = abap_false.
      rs_result-reason_code = 'INVALID_IBAN'.
      rs_result-detail = 'Beneficiary IBAN failed ISO 7064 Mod-97-10 check-digit verification'.
      RETURN.
    ENDIF.

    rs_result-allowed = abap_true.
    rs_result-reason_code = 'SOD_GATE_OK'.
    rs_result-detail = 'SoD matrix, Four-Plane Commit Ladder, GL balance, and IBAN verified'.
  ENDMETHOD.

ENDCLASS.
