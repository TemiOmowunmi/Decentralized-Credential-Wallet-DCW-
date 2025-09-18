;; user-wallet.clar

(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-CREDENTIAL-ID u101)
(define-constant ERR-CREDENTIAL-ALREADY-STORED u102)
(define-constant ERR-INVALID-DATA-HASH u103)
(define-constant ERR-INVALID-EXPIRY u104)
(define-constant ERR-INVALID-ATTRIBUTE-MASK u105)
(define-constant ERR-CREDENTIAL-NOT-FOUND u106)
(define-constant ERR-INVALID-OWNER u107)
(define-constant ERR-INVALID-RECIPIENT u108)
(define-constant ERR-INVALID-TIMESTAMP u109)
(define-constant ERR-AUTHORITY-NOT-VERIFIED u110)
(define-constant ERR-INVALID-MIN-ATTRIBUTES u111)
(define-constant ERR-INVALID-MAX-SHARES u112)
(define-constant ERR-UPDATE-NOT-ALLOWED u113)
(define-constant ERR-INVALID-UPDATE-PARAM u114)
(define-constant ERR-MAX-CREDENTIALS-EXCEEDED u115)
(define-constant ERR-INVALID-CREDENTIAL-TYPE u116)
(define-constant ERR-INVALID-VERIFICATION-LEVEL u117)
(define-constant ERR-INVALID-LOCATION u118)
(define-constant ERR-INVALID-CURRENCY u119)
(define-constant ERR-INVALID-STATUS u120)
(define-constant ERR-INVALID-NONCE u121)
(define-constant ERR-INVALID-SIGNATURE u122)
(define-constant ERR-INVALID-PROOF u123)
(define-constant ERR-INVALID-METADATA u124)
(define-constant ERR-INVALID-ACCESS-LEVEL u125)
(define-constant ERR-INVALID-BATCH-SIZE u126)
(define-constant ERR-INVALID-QUERY-PARAM u127)
(define-constant ERR-INVALID-TRANSFER-TARGET u128)
(define-constant ERR-INVALID-REVOKE-REASON u129)
(define-constant ERR-INVALID-ARCHIVE-STATUS u130)

(define-data-var next-credential-id uint u0)
(define-data-var max-credentials-per-user uint u100)
(define-data-var storage-fee uint u100)
(define-data-var authority-contract (optional principal) none)

(define-map user-credentials
  principal
  (list 100 (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (status bool))))

(define-map credential-ownership uint principal)

(define-map credential-shares
  uint
  (list 50 (tuple (share-id uint) (recipient principal) (attribute-mask (buff 32)) (expiry uint) (status bool))))

(define-map credential-updates
  uint
  (tuple (update-data-hash (buff 32)) (update-expiry uint) (update-timestamp uint) (updater principal)))

(define-map credential-metadata
  uint
  (tuple (location (string-utf8 100)) (currency (string-utf8 20)) (nonce uint) (signature (buff 65)) (proof (buff 128)) (access-level uint)))

(define-read-only (get-credential (id uint))
  (map-get? credential-metadata id))

(define-read-only (get-credential-shares (id uint))
  (map-get? credential-shares id))

(define-read-only (get-credential-updates (id uint))
  (map-get? credential-updates id))

(define-read-only (is-credential-owned-by (id uint) (owner principal))
  (is-eq (map-get? credential-ownership id) (some owner)))

(define-read-only (get-user-credentials (user principal))
  (default-to (list) (map-get? user-credentials user)))

(define-private (validate-credential-id (id uint))
  (if (> id u0)
      (ok true)
      (err ERR-INVALID-CREDENTIAL-ID)))

(define-private (validate-data-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
      (ok true)
      (err ERR-INVALID-DATA-HASH)))

(define-private (validate-expiry (expiry uint))
  (if (> expiry block-height)
      (ok true)
      (err ERR-INVALID-EXPIRY)))

(define-private (validate-attribute-mask (mask (buff 32)))
  (if (is-eq (len mask) u32)
      (ok true)
      (err ERR-INVALID-ATTRIBUTE-MASK)))

(define-private (validate-credential-type (type (string-utf8 50)))
  (if (or (is-eq type "diploma") (is-eq type "certification") (is-eq type "employment"))
      (ok true)
      (err ERR-INVALID-CREDENTIAL-TYPE)))

(define-private (validate-verification-level (level uint))
  (if (<= level u5)
      (ok true)
      (err ERR-INVALID-VERIFICATION-LEVEL)))

(define-private (validate-location (loc (string-utf8 100)))
  (if (and (> (len loc) u0) (<= (len loc) u100))
      (ok true)
      (err ERR-INVALID-LOCATION)))

(define-private (validate-currency (cur (string-utf8 20)))
  (if (or (is-eq cur "STX") (is-eq cur "USD") (is-eq cur "BTC"))
      (ok true)
      (err ERR-INVALID-CURRENCY)))

(define-private (validate-nonce (nonce uint))
  (if (> nonce u0)
      (ok true)
      (err ERR-INVALID-NONCE)))

(define-private (validate-signature (sig (buff 65)))
  (if (is-eq (len sig) u65)
      (ok true)
      (err ERR-INVALID-SIGNATURE)))

(define-private (validate-proof (proof (buff 128)))
  (if (is-eq (len proof) u128)
      (ok true)
      (err ERR-INVALID-PROOF)))

(define-private (validate-access-level (level uint))
  (if (<= level u3)
      (ok true)
      (err ERR-INVALID-ACCESS-LEVEL)))

(define-private (validate-principal (p principal))
  (if (not (is-eq p 'SP000000000000000000002Q6VF78))
      (ok true)
      (err ERR-NOT-AUTHORIZED)))

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (try! (validate-principal contract-principal))
    (asserts! (is-none (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set authority-contract (some contract-principal))
    (ok true)))

(define-public (set-max-credentials-per-user (new-max uint))
  (begin
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set max-credentials-per-user new-max)
    (ok true)))

(define-public (set-storage-fee (new-fee uint))
  (begin
    (asserts! (>= new-fee u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set storage-fee new-fee)
    (ok true)))

(define-public (store-credential
  (credential-id uint)
  (data-hash (buff 32))
  (expiry uint)
  (credential-type (string-utf8 50))
  (verification-level uint)
  (location (string-utf8 100))
  (currency (string-utf8 20))
  (nonce uint)
  (signature (buff 65))
  (proof (buff 128))
  (access-level uint))
  (let ((owner tx-sender)
        (next-id (var-get next-credential-id))
        (current-max (var-get max-credentials-per-user))
        (authority (var-get authority-contract)))
    (asserts! (< (len (get-user-credentials owner)) current-max) (err ERR-MAX-CREDENTIALS-EXCEEDED))
    (try! (validate-credential-id credential-id))
    (try! (validate-data-hash data-hash))
    (try! (validate-expiry expiry))
    (try! (validate-credential-type credential-type))
    (try! (validate-verification-level verification-level))
    (try! (validate-location location))
    (try! (validate-currency currency))
    (try! (validate-nonce nonce))
    (try! (validate-signature signature))
    (try! (validate-proof proof))
    (try! (validate-access-level access-level))
    (asserts! (is-eq (map-get? credential-ownership credential-id) (some owner)) (err ERR-NOT-AUTHORIZED))
    (let ((authority-recipient (unwrap! authority (err ERR-AUTHORITY-NOT-VERIFIED))))
      (try! (stx-transfer? (var-get storage-fee) tx-sender authority-recipient)))
    (map-set credential-ownership next-id owner)
    (map-set credential-metadata next-id
      {location: location, currency: currency, nonce: nonce, signature: signature, proof: proof, access-level: access-level})
    (match (map-get? user-credentials owner)
      existing-list
      (map-set user-credentials owner
        (unwrap-panic (as-max-len? (append existing-list {credential-id: next-id, data-hash: data-hash, expiry: expiry, credential-type: credential-type, verification-level: verification-level, status: true}) u100)))
      (map-set user-credentials owner (list {credential-id: next-id, data-hash: data-hash, expiry: expiry, credential-type: credential-type, verification-level: verification-level, status: true})))
    (var-set next-credential-id (+ next-id u1))
    (print {event: "credential-stored", id: next-id})
    (ok next-id)))

(define-public (update-credential
  (credential-id uint)
  (update-data-hash (buff 32))
  (update-expiry uint))
  (let ((owner tx-sender)
        (cred (get-user-credentials owner)))
    (asserts! (is-some (fold find-credential cred (some credential-id))) (err ERR-CREDENTIAL-NOT-FOUND))
    (asserts! (is-eq (map-get? credential-ownership credential-id) (some owner)) (err ERR-NOT-AUTHORIZED))
    (try! (validate-data-hash update-data-hash))
    (try! (validate-expiry update-expiry))
    (map-set credential-updates credential-id
      {update-data-hash: update-data-hash, update-expiry: update-expiry, update-timestamp: block-height, updater: owner})
    (print {event: "credential-updated", id: credential-id})
    (ok true)))

(define-private (find-credential (entry (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (status bool))) (target (optional uint)))
  (if (is-eq (get credential-id entry) (unwrap-panic target))
      (some true)
      none))

(define-public (create-share
  (credential-id uint)
  (recipient principal)
  (attribute-mask (buff 32))
  (expiry uint))
  (let ((owner tx-sender))
    (asserts! (is-credential-owned-by credential-id owner) (err ERR-NOT-AUTHORIZED))
    (try! (validate-attribute-mask attribute-mask))
    (try! (validate-expiry expiry))
    (try! (validate-principal recipient))
    (match (map-get? credential-shares credential-id)
      existing-shares
      (map-set credential-shares credential-id
        (unwrap-panic (as-max-len? (append existing-shares {share-id: (len existing-shares), recipient: recipient, attribute-mask: attribute-mask, expiry: expiry, status: true}) u50)))
      (map-set credential-shares credential-id (list {share-id: u0, recipient: recipient, attribute-mask: attribute-mask, expiry: expiry, status: true})))
    (print {event: "share-created", credential-id: credential-id, recipient: recipient})
    (ok true)))

(define-public (revoke-share
  (credential-id uint)
  (share-id uint))
  (let ((owner tx-sender))
    (asserts! (is-credential-owned-by credential-id owner) (err ERR-NOT-AUTHORIZED))
    (match (map-get? credential-shares credential-id)
      shares
      (let ((updated-shares (fold update-share-status shares (some share-id))))
        (map-set credential-shares credential-id updated-shares)
        (print {event: "share-revoked", credential-id: credential-id, share-id: share-id})
        (ok true))
      (err ERR-INVALID-CREDENTIAL-ID))))

(define-private (update-share-status (entry (tuple (share-id uint) (recipient principal) (attribute-mask (buff 32)) (expiry uint) (status bool))) (target (optional uint)))
  (if (is-eq (get share-id entry) (unwrap-panic target))
      (tuple (share-id (get share-id entry)) (recipient (get recipient entry)) (attribute-mask (get attribute-mask entry)) (expiry (get expiry entry)) (status false))
      entry))

(define-public (transfer-credential-ownership
  (credential-id uint)
  (new-owner principal))
  (let ((current-owner tx-sender))
    (asserts! (is-credential-owned-by credential-id current-owner) (err ERR-NOT-AUTHORIZED))
    (try! (validate-principal new-owner))
    (map-set credential-ownership credential-id new-owner)
    (match (map-get? user-credentials current-owner)
      current-list
      (map-set user-credentials current-owner (filter remove-credential current-list credential-id))
      (ok true))
    (match (map-get? user-credentials new-owner)
      new-list
      (map-set user-credentials new-owner
        (unwrap-panic (as-max-len? (append new-list (unwrap-panic (fold find-credential-entry (get-user-credentials current-owner) (some credential-id)))) u100)))
      (map-set user-credentials new-owner (list (unwrap-panic (fold find-credential-entry (get-user-credentials current-owner) (some credential-id))))))
    (print {event: "credential-transferred", id: credential-id, new-owner: new-owner})
    (ok true)))

(define-private (remove-credential (entry (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (status bool))) (id uint))
  (not (is-eq (get credential-id entry) id)))

(define-private (find-credential-entry (entry (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (status bool))) (target (optional uint)))
  (if (is-eq (get credential-id entry) (unwrap-panic target))
      entry
      none))

(define-public (archive-credential (credential-id uint))
  (let ((owner tx-sender))
    (asserts! (is-credential-owned-by credential-id owner) (err ERR-NOT-AUTHORIZED))
    (match (map-get? user-credentials owner)
      creds
      (let ((updated-creds (map update-credential-status creds credential-id)))
        (map-set user-credentials owner updated-creds)
        (print {event: "credential-archived", id: credential-id})
        (ok true))
      (err ERR-CREDENTIAL-NOT-FOUND))))

(define-private (update-credential-status (entry (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (status bool))))
  (if (is-eq (get credential-id entry) credential-id)
      (tuple (credential-id (get credential-id entry)) (data-hash (get data-hash entry)) (expiry (get expiry entry)) (credential-type (get credential-type entry)) (verification-level (get verification-level entry)) (status false))
      entry))

(define-public (batch-store-credentials
  (credentials (list 10 (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (location (string-utf8 100)) (currency (string-utf8 20)) (nonce uint) (signature (buff 65)) (proof (buff 128)) (access-level uint)))))
  (fold batch-store-single credentials (ok true)))

(define-private (batch-store-single (cred (tuple (credential-id uint) (data-hash (buff 32)) (expiry uint) (credential-type (string-utf8 50)) (verification-level uint) (location (string-utf8 100)) (currency (string-utf8 20)) (nonce uint) (signature (buff 65)) (proof (buff 128)) (access-level uint))) (prev (response bool uint)))
  (match prev
    success (store-credential (get credential-id cred) (get data-hash cred) (get expiry cred) (get credential-type cred) (get verification-level cred) (get location cred) (get currency cred) (get nonce cred) (get signature cred) (get proof cred) (get access-level cred))
    error prev))

(define-public (get-credential-count (user principal))
  (ok (len (get-user-credentials user))))

(define-public (verify-credential-status (id uint))
  (let ((owner (unwrap-panic (map-get? credential-ownership id))))
    (match (fold find-credential (get-user-credentials owner) (some id))
      found (ok (get status found))
      (err ERR-CREDENTIAL-NOT-FOUND))))

(define-public (register-credential (credential-id uint) (owner principal))
  (begin
    (asserts! (is-eq tx-sender (contract-call? .credential-issuer get-issuer-address)) (err ERR-NOT-AUTHORIZED))
    (map-set credential-ownership credential-id owner)
    (ok true)))