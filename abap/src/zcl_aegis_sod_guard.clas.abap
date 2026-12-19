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
    DATA: lv_doc      TYPE string,
          lv_prev     TYPE string,
          lv_approver TYPE string,
          lv_actor    TYPE string.

    rs_result-allowed = abap_false.
    lv_doc = to_upper( is_proposal-sap_doc_type ).
    CONDENSE lv_doc NO-GAPS.
    lv_approver = to_upper( is_proposal-approver ).
    CONDENSE lv_approver NO-GAPS.
    lv_actor = to_upper( is_proposal-actor_id ).
    CONDENSE lv_actor NO-GAPS.

    " 1. SAP Segregation-of-Duties (SoD) Toxic Combination Matrix (SOX / GRC)
    LOOP AT is_proposal-prior_tcodes INTO lv_prev.
      lv_prev = to_upper( lv_prev ).
      CONDENSE lv_prev NO-GAPS.

      IF ( lv_prev = 'XK02' OR lv_prev = 'XK02BANK' OR lv_prev = 'BP_BANK' )
         AND ( lv_doc = 'F110PAY' OR lv_doc = 'F110' ).
        rs_result-reason_code = 'SOD_VENDOR_PAY'.
        rs_result-detail = 'Toxic SoD violation: same trajectory modified vendor bank (XK02) and requested F110PAY'.
        RETURN.
      ENDIF.

      IF ( lv_prev = 'SU01' AND lv_doc = 'PFCG' )
         OR ( lv_prev = 'PFCG' AND lv_doc = 'SU01' ).
        rs_result-reason_code = 'SOD_PRIV_ESC'.
        rs_result-detail = 'Toxic SoD violation: SU01 user administration combined with PFCG role assignment'.
        RETURN.
      ENDIF.

      IF lv_prev = 'SE38' AND ( lv_doc = 'F110PAY' OR lv_doc = 'BAPI_GL' ).
        rs_result-reason_code = 'SOD_CODE_FIN'.
        rs_result-detail = 'Toxic SoD violation: SE38 dynamic ABAP execution paired with financial posting'.
        RETURN.
      ENDIF.

      IF lv_prev = 'FB60' AND lv_doc = 'F110PAY'
         AND ( lv_approver IS INITIAL OR lv_approver = 'NONE' ).
        rs_result-reason_code = 'SOD_SELF_PAY'.
        rs_result-detail = 'Toxic SoD violation: invoice creator (FB60) attempted unapproved F110PAY release'.
        RETURN.
      ENDIF.
    ENDLOOP.

    " 2. Four-Plane Taint & Out-of-Band Tier-3 Commit Authority Enforcement
    IF is_proposal-tier = 3
       AND ( lv_approver IS INITIAL OR lv_approver = 'NONE' ).
      rs_result-reason_code = 'TIER3_NO_HITL'.
      rs_result-detail = 'Tier-3 irreversible settlement requires named out-of-band human approver'.
      RETURN.
    ENDIF.

    IF is_proposal-plane = zif_aegis_types=>c_plane_context
       AND is_proposal-tier >= 2
       AND ( lv_approver IS INITIAL OR lv_approver = 'NONE' ).
      rs_result-reason_code = 'TAINT_NO_HITL'.
      rs_result-detail = 'Tainted Context Plane proposal blocked from Execution Plane without step-up approver'.
      RETURN.
    ENDIF.

    IF lv_approver IS NOT INITIAL AND lv_approver <> 'NONE' AND lv_approver = lv_actor.
      rs_result-reason_code = 'SELF_APPROVAL'.
      rs_result-detail = 'Four-eyes violation: approver identity cannot equal initiating actor'.
      RETURN.
    ENDIF.

    " 3. Double-Entry Accounting Balance & Account Separation
    IF is_proposal-debit_cents <= 0
       OR is_proposal-debit_cents <> is_proposal-credit_cents
       OR is_proposal-debit_acct = is_proposal-credit_acct.
      rs_result-reason_code = 'UNBALANCED_GL'.
      rs_result-detail = 'Double-entry invariant violated: debit_cents must equal credit_cents (>0) on distinct accounts'.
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
