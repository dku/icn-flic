(ns flic.crypto
  "AEAD manifest encryption (draft-irtf-icnrg-flic-07 Section 3.8.1) with
  AES-128-GCM and AES-256-GCM.  In the NDN adaptation there is no outer
  Manifest TLV, so the AAD is the SecurityCtx TLV bytes followed by the Node
  TLV header, exactly as produced by the C++ and Go implementations."
  (:require [icn-clj.tlv :as tlv]
            [flic.tlv :as ft]
            [flic.codec :as codec])
  (:import [javax.crypto Cipher]
           [javax.crypto.spec GCMParameterSpec SecretKeySpec]
           [java.security SecureRandom]))

(def aes-128-gcm 1)
(def aes-256-gcm 2)

(defn- key-length [mode]
  (condp = mode
    aes-128-gcm 16
    aes-256-gcm 32
    (codec/error "AEAD mode not supported (only AES-GCM is implemented)")))

(defn random-nonce
  "A 12-byte AEAD nonce."
  ^bytes []
  (let [nonce (byte-array 12)]
    (.nextBytes (SecureRandom.) nonce)
    nonce))

(defn encode-security-ctx
  "SecurityCtx TLV with an AEADCtx."
  ^bytes [{:keys [key-num nonce mode kdf]}]
  (let [aead (tlv/tlv ft/aead-ctx
                      (tlv/cat-bytes
                       (ft/block-int ft/key-num key-num)
                       (tlv/tlv ft/nonce nonce)
                       (ft/block-int ft/aead-mode mode)
                       (when kdf
                         (tlv/tlv ft/kdf-data
                                  (tlv/cat-bytes
                                   (ft/block-int ft/kdf-alg (:alg kdf))
                                   (when (:info kdf) (tlv/tlv ft/kdf-info (:info kdf))))))))]
    (tlv/tlv ft/security-ctx aead)))

(defn- gcm-cipher
  [op mode ^bytes key ^bytes nonce]
  (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")
        spec (GCMParameterSpec. 128 nonce)]
    (.init cipher (case op :encrypt Cipher/ENCRYPT_MODE Cipher/DECRYPT_MODE)
           (SecretKeySpec. key "AES") spec)
    cipher))

(defn aead-seal
  "AES-GCM encrypt: returns [ciphertext tag]."
  [mode ^bytes key ^bytes nonce ^bytes plaintext ^bytes aad]
  (let [_ (key-length mode)
        cipher (gcm-cipher :encrypt mode key nonce)]
    (when (pos? (alength aad)) (.updateAAD cipher aad))
    (let [sealed (.doFinal cipher plaintext)
          tag-len 16
          ct (java.util.Arrays/copyOfRange sealed 0 (- (alength sealed) tag-len))
          tag (java.util.Arrays/copyOfRange sealed (- (alength sealed) tag-len) (alength sealed))]
      [ct tag])))

(defn aead-open
  "AES-GCM decrypt with authentication; returns plaintext or nil."
  [mode ^bytes key ^bytes nonce ^bytes ciphertext ^bytes tag ^bytes aad]
  (try
    (let [_ (key-length mode)
          cipher (gcm-cipher :decrypt mode key nonce)
          sealed (tlv/cat-bytes ciphertext tag)]
      (when (pos? (alength aad)) (.updateAAD cipher aad))
      (.doFinal cipher sealed))
    (catch javax.crypto.AEADBadTagException _ nil)
    (catch Exception _ nil)))

(defn encode-encrypted-manifest
  "Encrypt a Node and encode the manifest payload."
  ^bytes [node {:keys [nonce] :as ctx} ^bytes key]
  (when-not (= 12 (alength nonce))
    (codec/error "AEAD nonce must be 12 bytes"))
  (let [security-ctx (encode-security-ctx ctx)
        node-body (codec/encode-node-body node)
        node-header (tlv/cat-bytes (tlv/encode-varint ft/node)
                                   (tlv/encode-varint (alength node-body)))
        aad (tlv/cat-bytes security-ctx node-header)
        [ct tag] (aead-seal (:mode ctx) key nonce node-body aad)
        encrypted-header (tlv/cat-bytes (tlv/encode-varint ft/encrypted-node)
                                        (tlv/encode-varint (alength ct)))
        tag-header (tlv/cat-bytes (tlv/encode-varint ft/auth-tag)
                                  (tlv/encode-varint (alength tag)))]
    (tlv/cat-bytes security-ctx encrypted-header ct tag-header tag)))

(defn decode-encrypted-manifest
  "Decrypt and decode an encrypted manifest payload."
  [^bytes payload ^bytes key]
  (let [m (codec/decode-manifest payload)
        aead (:aead (:security-ctx m))
        ct (:encrypted-node m)
        tag (:auth-tag m)]
    (when-not (and aead ct tag)
      (codec/error "manifest is not encrypted"))
    (when-not (= 12 (alength (:nonce aead)))
      (codec/error "AEAD nonce must be 12 bytes"))
    ;; Locate the EncryptedNode TLV so the AAD can be reconstructed with the
    ;; Node type and the same length.
    (let [raw-start (loop [off 0]
                      (when (< off (alength payload))
                        (let [{:keys [type next]} (tlv/read-tlv payload off)]
                          (if (= type ft/encrypted-node)
                            off
                            (recur next)))))
          node-header (tlv/cat-bytes (tlv/encode-varint ft/node)
                                     (tlv/encode-varint (alength ct)))
          aad (tlv/cat-bytes (java.util.Arrays/copyOfRange payload 0 raw-start)
                             node-header)
          plaintext (aead-open (:mode aead) key (:nonce aead) ct tag aad)]
      (when (nil? plaintext)
        (codec/error "AEAD authentication failed"))
      (assoc m :node (codec/decode-node plaintext) :encrypted-node nil))))
