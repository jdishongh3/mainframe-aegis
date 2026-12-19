INTERFACE zif_aegis_types PUBLIC.

  CONSTANTS:
    c_wire_magic      TYPE c LENGTH 6  VALUE 'AEGIS1',
    c_rcpt_magic      TYPE c LENGTH 6  VALUE 'RCPT01',
    c_genesis_chain   TYPE c LENGTH 16 VALUE '0000000000000000',
    c_plane_control   TYPE c LENGTH 1  VALUE 'C',
    c_plane_context   TYPE c LENGTH 1  VALUE 'X',
    c_plane_execution TYPE c LENGTH 1  VALUE 'E',
    c_plane_memory    TYPE c LENGTH 1  VALUE 'M',
    c_wire_demo_key   TYPE string      VALUE 'AEGIS-SAP-TO-ZOS-WIRE-KEY-2026!!',
    c_rcpt_demo_key   TYPE string      VALUE 'AEGIS-ZOS-TO-SAP-RCPT-KEY-2026!!'.

  TYPES:
    ty_tcode_tab TYPE STANDARD TABLE OF string WITH EMPTY KEY,
    ty_str_tab   TYPE STANDARD TABLE OF string WITH EMPTY KEY,

    BEGIN OF ty_sap_proposal,
      seq_no        TYPE i,
      nonce         TYPE string,
      post_date     TYPE c LENGTH 8,
      sap_doc_type  TYPE string,
      plane         TYPE c LENGTH 1,
      tier          TYPE i,
      actor_id      TYPE string,
      debit_acct    TYPE string,
      credit_acct   TYPE string,
      benef_iban    TYPE string,
      currency      TYPE c LENGTH 3,
      debit_cents   TYPE int8,
      credit_cents  TYPE int8,
      approver      TYPE string,
      raw_memo      TYPE string,
      prior_tcodes  TYPE ty_tcode_tab,
    END OF ty_sap_proposal,

    BEGIN OF ty_airlock_result,
      passed        TYPE abap_bool,
      sanitized     TYPE c LENGTH 17,
      reason_code   TYPE string,
      detail        TYPE string,
    END OF ty_airlock_result,

    BEGIN OF ty_sod_result,
      allowed       TYPE abap_bool,
      reason_code   TYPE string,
      detail        TYPE string,
    END OF ty_sod_result,

    BEGIN OF ty_wire_result,
      sealed        TYPE abap_bool,
      reason_code   TYPE string,
      detail        TYPE string,
      wire_frame    TYPE string,
      frame_hash    TYPE string,
      next_chain    TYPE c LENGTH 16,
    END OF ty_wire_result,

    BEGIN OF ty_receipt_verdict,
      authentic     TYPE abap_bool,
      seq_no        TYPE string,
      nonce         TYPE string,
      status        TYPE string,
      reason_code   TYPE string,
      posted_cents  TYPE int8,
      ledger_dr     TYPE int8,
      ledger_cr     TYPE int8,
      balanced      TYPE abap_bool,
      chain_head    TYPE string,
      detail        TYPE string,
    END OF ty_receipt_verdict.

ENDINTERFACE.
