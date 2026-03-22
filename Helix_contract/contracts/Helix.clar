;; ============================================================
;; Helix - Genetic Data Ownership Protocol
;; ============================================================
;; DNA test results stay under patient control with granular
;; consent for research sharing. Patients register their
;; encrypted genetic data records, manage researcher access,
;; and receive compensation when their data is used.
;; ============================================================

;; ============================================================
;; Constants
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-REGISTERED       (err u102))
(define-constant ERR-RECORD-NOT-FOUND     (err u103))
(define-constant ERR-CONSENT-NOT-FOUND    (err u104))
(define-constant ERR-CONSENT-EXPIRED      (err u105))
(define-constant ERR-CONSENT-REVOKED      (err u106))
(define-constant ERR-RESEARCHER-NOT-FOUND (err u107))
(define-constant ERR-INVALID-CATEGORY     (err u108))
(define-constant ERR-INVALID-DURATION     (err u109))
(define-constant ERR-INSUFFICIENT-PAYMENT (err u110))
(define-constant ERR-TRANSFER-FAILED      (err u111))
(define-constant ERR-ALREADY-CONSENTED    (err u112))
(define-constant ERR-PAUSED               (err u113))
(define-constant ERR-INVALID-HASH         (err u114))
(define-constant ERR-REQUEST-NOT-FOUND    (err u115))
(define-constant ERR-REQUEST-ALREADY-PROCESSED (err u116))

;; Data category bit flags (bitmask)
;; Researchers must request only the categories they need
(define-constant CATEGORY-ANCESTRY        u1)    ;; bit 0
(define-constant CATEGORY-HEALTH-RISK     u2)    ;; bit 1
(define-constant CATEGORY-CARRIER-STATUS  u4)    ;; bit 2
(define-constant CATEGORY-PHARMACOGENOMICS u8)   ;; bit 3
(define-constant CATEGORY-TRAITS          u16)   ;; bit 4
(define-constant CATEGORY-RAW-SEQUENCE    u32)   ;; bit 5 - most sensitive
(define-constant CATEGORY-ALL             u63)   ;; all six categories

;; Duration limits (in blocks, ~10 min/block on Stacks)
(define-constant MIN-CONSENT-DURATION     u144)  ;; ~1 day
(define-constant MAX-CONSENT-DURATION     u52560) ;; ~1 year

;; Platform fee: 10% of access payments go to protocol treasury
(define-constant PLATFORM-FEE-BPS         u1000) ;; basis points
(define-constant BPS-DENOMINATOR          u10000)

;; ============================================================
;; Data Vars
;; ============================================================

(define-data-var contract-paused bool false)
(define-data-var treasury-balance uint u0)
(define-data-var total-patients uint u0)
(define-data-var total-researchers uint u0)
(define-data-var total-consents-issued uint u0)
(define-data-var total-access-payments uint u0)
(define-data-var next-record-id uint u1)
(define-data-var next-consent-id uint u1)
(define-data-var next-request-id uint u1)

;; ============================================================
;; Data Maps
;; ============================================================

;; Patient profile
(define-map patients
  { patient: principal }
  {
    registered-at: uint,       ;; block height
    record-count: uint,
    consent-count: uint,
    earnings: uint,            ;; total STX earned from data sharing
    is-active: bool
  }
)

;; Genetic data record (stores encrypted data reference, not raw DNA)
(define-map genetic-records
  { record-id: uint }
  {
    patient: principal,
    ;; SHA-256 hash of the encrypted data bundle stored off-chain
    data-hash: (buff 32),
    ;; IPFS CID or other content-addressable URI (ASCII, max 128 chars)
    storage-uri: (string-ascii 128),
    ;; Bitmask of which data categories are in this record
    categories: uint,
    ;; Public key hint used to encrypt the data (patient holds private key)
    encryption-key-hint: (string-ascii 64),
    created-at: uint,
    updated-at: uint,
    is-active: bool
  }
)

;; Map patient -> list of record IDs (up to 20 records per patient)
(define-map patient-records
  { patient: principal, index: uint }
  { record-id: uint }
)

(define-map patient-record-count
  { patient: principal }
  { count: uint }
)

;; Verified researcher/institution profile
(define-map researchers
  { researcher: principal }
  {
    name: (string-ascii 64),
    institution: (string-ascii 128),
    registered-at: uint,
    access-count: uint,
    total-paid: uint,          ;; total STX paid to patients
    is-verified: bool,
    is-active: bool
  }
)

;; Access request: researcher asks patient for consent
(define-map access-requests
  { request-id: uint }
  {
    researcher: principal,
    patient: principal,
    record-id: uint,
    ;; which categories the researcher wants access to
    requested-categories: uint,
    ;; STX offered per access grant (in micro-STX)
    offered-payment: uint,
    ;; how long the researcher wants access (in blocks)
    requested-duration: uint,
    purpose: (string-ascii 256),
    requested-at: uint,
    ;; "pending" | "approved" | "rejected" | "cancelled"
    status: (string-ascii 16)
  }
)

;; Active consent record
(define-map consents
  { consent-id: uint }
  {
    patient: principal,
    researcher: principal,
    record-id: uint,
    ;; which categories are accessible under this consent
    granted-categories: uint,
    granted-at: uint,
    expires-at: uint,
    ;; optional: link to IRB approval or study protocol hash
    study-ref: (string-ascii 128),
    is-revoked: bool,
    payment-received: uint
  }
)

;; Index: (researcher, record-id) -> active consent-id
;; Makes it easy for a researcher to look up their access
(define-map researcher-record-consent
  { researcher: principal, record-id: uint }
  { consent-id: uint }
)

;; Audit log: every significant action is logged immutably
(define-map audit-log
  { entry-id: uint }
  {
    actor: principal,
    action: (string-ascii 32),
    target-id: uint,           ;; record-id, consent-id, or request-id
    block-height: uint
  }
)

(define-data-var next-audit-id uint u1)

;; ============================================================
;; Private Helpers
;; ============================================================

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-not-paused)
  (not (var-get contract-paused))
)

(define-private (valid-categories (cats uint))
  ;; categories must be non-zero and fit within the 6-bit mask
  (and (> cats u0) (<= cats CATEGORY-ALL))
)

(define-private (categories-subset (subset uint) (superset uint))
  ;; true if every bit in subset is also in superset
  (is-eq (bit-and subset superset) subset)
)

(define-private (compute-platform-fee (amount uint))
  (/ (* amount PLATFORM-FEE-BPS) BPS-DENOMINATOR)
)

(define-private (log-action (actor principal) (action (string-ascii 32)) (target-id uint))
  (let ((entry-id (var-get next-audit-id)))
    (map-set audit-log
      { entry-id: entry-id }
      {
        actor: actor,
        action: action,
        target-id: target-id,
        block-height: stacks-block-height
      }
    )
    (var-set next-audit-id (+ entry-id u1))
    entry-id
  )
)

(define-private (increment-patient-record-count (patient principal))
  (let ((current (default-to { count: u0 }
                   (map-get? patient-record-count { patient: patient }))))
    (map-set patient-record-count
      { patient: patient }
      { count: (+ (get count current) u1) }
    )
    (get count current)
  )
)

;; ============================================================
;; Patient Functions
;; ============================================================

;; Register as a patient (data owner)
(define-public (register-patient)
  (begin
    (asserts! (is-not-paused) ERR-PAUSED)
    (asserts! (is-none (map-get? patients { patient: tx-sender }))
              ERR-ALREADY-REGISTERED)
    (map-set patients
      { patient: tx-sender }
      {
        registered-at: stacks-block-height,
        record-count:  u0,
        consent-count: u0,
        earnings:      u0,
        is-active:     true
      }
    )
    (var-set total-patients (+ (var-get total-patients) u1))
    (log-action tx-sender "patient-registered" u0)
    (ok true)
  )
)

;; Add a genetic data record (reference to encrypted off-chain data)
(define-public (add-genetic-record
    (data-hash           (buff 32))
    (storage-uri         (string-ascii 128))
    (categories          uint)
    (encryption-key-hint (string-ascii 64)))
  (let (
    (patient-info (unwrap! (map-get? patients { patient: tx-sender })
                           ERR-NOT-REGISTERED))
    (record-id    (var-get next-record-id))
    (rec-index    (increment-patient-record-count tx-sender))
  )
    (asserts! (is-not-paused) ERR-PAUSED)
    (asserts! (get is-active patient-info) ERR-NOT-AUTHORIZED)
    (asserts! (valid-categories categories) ERR-INVALID-CATEGORY)
    ;; data-hash must be exactly 32 bytes
    (asserts! (is-eq (len data-hash) u32) ERR-INVALID-HASH)

    (map-set genetic-records
      { record-id: record-id }
      {
        patient:              tx-sender,
        data-hash:            data-hash,
        storage-uri:          storage-uri,
        categories:           categories,
        encryption-key-hint:  encryption-key-hint,
        created-at:           stacks-block-height,
        updated-at:           stacks-block-height,
        is-active:            true
      }
    )
    ;; Track which records belong to this patient
    (map-set patient-records
      { patient: tx-sender, index: rec-index }
      { record-id: record-id }
    )
    ;; Update patient stats
    (map-set patients
      { patient: tx-sender }
      (merge patient-info { record-count: (+ (get record-count patient-info) u1) })
    )
    (var-set next-record-id (+ record-id u1))
    (log-action tx-sender "record-added" record-id)
    (ok record-id)
  )
)

;; Update the storage URI and/or data hash for a record (re-encryption / migration)
(define-public (update-genetic-record
    (record-id       uint)
    (new-data-hash   (buff 32))
    (new-storage-uri (string-ascii 128))
    (new-key-hint    (string-ascii 64)))
  (let ((record (unwrap! (map-get? genetic-records { record-id: record-id })
                         ERR-RECORD-NOT-FOUND)))
    (asserts! (is-not-paused) ERR-PAUSED)
    (asserts! (is-eq (get patient record) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (get is-active record) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (len new-data-hash) u32) ERR-INVALID-HASH)

    (map-set genetic-records
      { record-id: record-id }
      (merge record {
        data-hash:           new-data-hash,
        storage-uri:         new-storage-uri,
        encryption-key-hint: new-key-hint,
        updated-at:          stacks-block-height
      })
    )
    (log-action tx-sender "record-updated" record-id)
    (ok true)
  )
)

;; Deactivate a genetic record (stops new consents; existing ones unaffected)
(define-public (deactivate-record (record-id uint))
  (let ((record (unwrap! (map-get? genetic-records { record-id: record-id })
                         ERR-RECORD-NOT-FOUND)))
    (asserts! (is-eq (get patient record) tx-sender) ERR-NOT-AUTHORIZED)
    (map-set genetic-records
      { record-id: record-id }
      (merge record { is-active: false, updated-at: stacks-block-height })
    )
    (log-action tx-sender "record-deactivated" record-id)
    (ok true)
  )
)

;; Approve an access request and grant a consent
(define-public (approve-access-request
    (request-id uint)
    (study-ref  (string-ascii 128)))
  (let (
    (request    (unwrap! (map-get? access-requests { request-id: request-id })
                         ERR-REQUEST-NOT-FOUND))
    (patient    (unwrap! (map-get? patients { patient: tx-sender })
                         ERR-NOT-REGISTERED))
    (record     (unwrap! (map-get? genetic-records
                           { record-id: (get record-id request) })
                         ERR-RECORD-NOT-FOUND))
    (consent-id  (var-get next-consent-id))
    (payment     (get offered-payment request))
    (fee         (compute-platform-fee payment))
    (net         (- payment fee))
  )
    (asserts! (is-not-paused) ERR-PAUSED)
    ;; Only the patient who owns the record can approve
    (asserts! (is-eq tx-sender (get patient request)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status request) "pending") ERR-REQUEST-ALREADY-PROCESSED)
    (asserts! (get is-active record) ERR-NOT-AUTHORIZED)

    (let ((expires-at (+ stacks-block-height (get requested-duration request))))
      ;; Transfer payment from researcher to patient and protocol treasury
      (if (> payment u0)
        (begin
          (try! (stx-transfer? net (get researcher request) tx-sender))
          (try! (stx-transfer? fee (get researcher request) (as-contract tx-sender)))
          (var-set treasury-balance (+ (var-get treasury-balance) fee))
          (var-set total-access-payments (+ (var-get total-access-payments) payment))
          ;; Update patient earnings and consent count
          (map-set patients
            { patient: tx-sender }
            (merge patient {
              consent-count: (+ (get consent-count patient) u1),
              earnings:      (+ (get earnings patient) net)
            })
          )
        )
        ;; No payment (pro-bono / public-good research)
        (map-set patients
          { patient: tx-sender }
          (merge patient { consent-count: (+ (get consent-count patient) u1) })
        )
      )
      ;; Record the consent
      (map-set consents
        { consent-id: consent-id }
        {
          patient:            tx-sender,
          researcher:         (get researcher request),
          record-id:          (get record-id request),
          granted-categories: (get requested-categories request),
          granted-at:         stacks-block-height,
          expires-at:         expires-at,
          study-ref:          study-ref,
          is-revoked:         false,
          payment-received:   net
        }
      )
      ;; Index for fast researcher lookup
      (map-set researcher-record-consent
        { researcher: (get researcher request), record-id: (get record-id request) }
        { consent-id: consent-id }
      )
      ;; Mark request as approved
      (map-set access-requests
        { request-id: request-id }
        (merge request { status: "approved" })
      )
      (var-set next-consent-id (+ consent-id u1))
      (var-set total-consents-issued (+ (var-get total-consents-issued) u1))
      (log-action tx-sender "consent-granted" consent-id)
      (ok consent-id)
    )
  )
)

;; Reject an access request
(define-public (reject-access-request (request-id uint))
  (let ((request (unwrap! (map-get? access-requests { request-id: request-id })
                          ERR-REQUEST-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get patient request)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status request) "pending") ERR-REQUEST-ALREADY-PROCESSED)
    (map-set access-requests
      { request-id: request-id }
      (merge request { status: "rejected" })
    )
    (log-action tx-sender "request-rejected" request-id)
    (ok true)
  )
)

;; Patient revokes an active consent at any time
(define-public (revoke-consent (consent-id uint))
  (let ((consent (unwrap! (map-get? consents { consent-id: consent-id })
                          ERR-CONSENT-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get patient consent)) ERR-NOT-AUTHORIZED)
    (asserts! (not (get is-revoked consent)) ERR-CONSENT-REVOKED)
    (map-set consents
      { consent-id: consent-id }
      (merge consent { is-revoked: true })
    )
    ;; Remove the fast-lookup index so check-access returns false immediately
    (map-delete researcher-record-consent
      { researcher: (get researcher consent), record-id: (get record-id consent) }
    )
    (log-action tx-sender "consent-revoked" consent-id)
    (ok true)
  )
)

;; ============================================================
;; Researcher Functions
;; ============================================================

;; Register as a researcher / institution
(define-public (register-researcher
    (name        (string-ascii 64))
    (institution (string-ascii 128)))
  (begin
    (asserts! (is-not-paused) ERR-PAUSED)
    (asserts! (is-none (map-get? researchers { researcher: tx-sender }))
              ERR-ALREADY-REGISTERED)
    (map-set researchers
      { researcher: tx-sender }
      {
        name:          name,
        institution:   institution,
        registered-at: stacks-block-height,
        access-count:  u0,
        total-paid:    u0,
        is-verified:   false,   ;; owner must verify before requests are allowed
        is-active:     true
      }
    )
    (var-set total-researchers (+ (var-get total-researchers) u1))
    (log-action tx-sender "researcher-registered" u0)
    (ok true)
  )
)

;; Submit an access request to a patient for a specific record
(define-public (request-access
    (patient              principal)
    (record-id            uint)
    (requested-categories uint)
    (offered-payment      uint)   ;; micro-STX; 0 = pro-bono
    (duration-blocks      uint)
    (purpose              (string-ascii 256)))
  (let (
    (researcher-info (unwrap! (map-get? researchers { researcher: tx-sender })
                              ERR-RESEARCHER-NOT-FOUND))
    (record          (unwrap! (map-get? genetic-records { record-id: record-id })
                              ERR-RECORD-NOT-FOUND))
    (request-id      (var-get next-request-id))
  )
    (asserts! (is-not-paused) ERR-PAUSED)
    (asserts! (get is-active researcher-info) ERR-NOT-AUTHORIZED)
    (asserts! (get is-verified researcher-info) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get patient record) patient) ERR-NOT-AUTHORIZED)
    (asserts! (get is-active record) ERR-RECORD-NOT-FOUND)
    (asserts! (valid-categories requested-categories) ERR-INVALID-CATEGORY)
    ;; Researcher can only ask for categories present in the record
    (asserts! (categories-subset requested-categories (get categories record))
              ERR-INVALID-CATEGORY)
    (asserts! (>= duration-blocks MIN-CONSENT-DURATION) ERR-INVALID-DURATION)
    (asserts! (<= duration-blocks MAX-CONSENT-DURATION) ERR-INVALID-DURATION)

    (map-set access-requests
      { request-id: request-id }
      {
        researcher:           tx-sender,
        patient:              patient,
        record-id:            record-id,
        requested-categories: requested-categories,
        offered-payment:      offered-payment,
        requested-duration:   duration-blocks,
        purpose:              purpose,
        requested-at:         stacks-block-height,
        status:               "pending"
      }
    )
    (var-set next-request-id (+ request-id u1))
    (log-action tx-sender "access-requested" request-id)
    (ok request-id)
  )
)

;; Researcher cancels a pending request (e.g., study ended before approval)
(define-public (cancel-access-request (request-id uint))
  (let ((request (unwrap! (map-get? access-requests { request-id: request-id })
                          ERR-REQUEST-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get researcher request)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status request) "pending") ERR-REQUEST-ALREADY-PROCESSED)
    (map-set access-requests
      { request-id: request-id }
      (merge request { status: "cancelled" })
    )
    (log-action tx-sender "request-cancelled" request-id)
    (ok true)
  )
)

;; ============================================================
;; Read-Only: Consent Verification
;; ============================================================

;; Check whether a researcher currently has valid consent for a record
(define-read-only (check-access
    (researcher principal)
    (record-id  uint))
  (match (map-get? researcher-record-consent { researcher: researcher, record-id: record-id })
    consent-ref
      (match (map-get? consents { consent-id: (get consent-id consent-ref) })
        consent
          (if (and
                (not (get is-revoked consent))
                (> (get expires-at consent) stacks-block-height))
            (ok {
              has-access:         true,
              consent-id:         (get consent-id consent-ref),
              granted-categories: (get granted-categories consent),
              expires-at:         (get expires-at consent),
              blocks-remaining:   (- (get expires-at consent) stacks-block-height)
            })
            (ok {
              has-access:         false,
              consent-id:         (get consent-id consent-ref),
              granted-categories: u0,
              expires-at:         (get expires-at consent),
              blocks-remaining:   u0
            })
          )
        (err ERR-CONSENT-NOT-FOUND)
      )
    (ok {
      has-access:         false,
      consent-id:         u0,
      granted-categories: u0,
      expires-at:         u0,
      blocks-remaining:   u0
    })
  )
)

;; Check if a researcher has access to a specific data category for a record
(define-read-only (check-category-access
    (researcher principal)
    (record-id  uint)
    (category   uint))
  (match (map-get? researcher-record-consent { researcher: researcher, record-id: record-id })
    consent-ref
      (match (map-get? consents { consent-id: (get consent-id consent-ref) })
        consent
          (ok (and
                (not (get is-revoked consent))
                (> (get expires-at consent) stacks-block-height)
                (is-eq (bit-and (get granted-categories consent) category) category)
              ))
        (ok false)
      )
    (ok false)
  )
)

;; ============================================================
;; Read-Only: Getters
;; ============================================================

(define-read-only (get-patient (patient principal))
  (map-get? patients { patient: patient })
)

(define-read-only (get-genetic-record (record-id uint))
  (map-get? genetic-records { record-id: record-id })
)

(define-read-only (get-patient-record-at (patient principal) (index uint))
  (map-get? patient-records { patient: patient, index: index })
)

(define-read-only (get-patient-record-count (patient principal))
  (default-to { count: u0 } (map-get? patient-record-count { patient: patient }))
)

(define-read-only (get-researcher (researcher principal))
  (map-get? researchers { researcher: researcher })
)

(define-read-only (get-consent (consent-id uint))
  (map-get? consents { consent-id: consent-id })
)

(define-read-only (get-access-request (request-id uint))
  (map-get? access-requests { request-id: request-id })
)

(define-read-only (get-audit-entry (entry-id uint))
  (map-get? audit-log { entry-id: entry-id })
)

(define-read-only (get-protocol-stats)
  {
    total-patients:        (var-get total-patients),
    total-researchers:     (var-get total-researchers),
    total-consents-issued: (var-get total-consents-issued),
    total-access-payments: (var-get total-access-payments),
    treasury-balance:      (var-get treasury-balance),
    is-paused:             (var-get contract-paused),
    current-block:         stacks-block-height
  }
)

;; ============================================================
;; Admin Functions (CONTRACT-OWNER only)
;; ============================================================

;; Verify a researcher so they can submit access requests
(define-public (verify-researcher (researcher principal))
  (let ((researcher-info (unwrap! (map-get? researchers { researcher: researcher })
                                  ERR-RESEARCHER-NOT-FOUND)))
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set researchers
      { researcher: researcher }
      (merge researcher-info { is-verified: true })
    )
    (log-action tx-sender "researcher-verified" u0)
    (ok true)
  )
)

;; Revoke researcher verification (e.g., ethics violation reported)
(define-public (revoke-researcher (researcher principal))
  (let ((researcher-info (unwrap! (map-get? researchers { researcher: researcher })
                                  ERR-RESEARCHER-NOT-FOUND)))
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (map-set researchers
      { researcher: researcher }
      (merge researcher-info { is-verified: false, is-active: false })
    )
    (log-action tx-sender "researcher-revoked" u0)
    (ok true)
  )
)

;; Pause or unpause all patient-facing and researcher-facing actions
(define-public (set-paused (paused bool))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (var-set contract-paused paused)
    (log-action tx-sender "pause-toggled" (if paused u1 u0))
    (ok true)
  )
)

;; Withdraw treasury funds to a recipient (e.g., protocol grants or development)
(define-public (withdraw-treasury (amount uint) (recipient principal))
  (begin
    (asserts! (is-owner) ERR-NOT-AUTHORIZED)
    (asserts! (<= amount (var-get treasury-balance)) ERR-INSUFFICIENT-PAYMENT)
    (try! (as-contract (stx-transfer? amount tx-sender recipient)))
    (var-set treasury-balance (- (var-get treasury-balance) amount))
    (log-action tx-sender "treasury-withdrawal" amount)
    (ok true)
  )
)
