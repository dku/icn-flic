(ns flic.codec
  "Pure encode/decode of NDN-FLIC/1 manifests.  The model is plain maps:

    pointer     {:hash 32B :segment-id? :size? :link?}
    group-data  {:nc-id? :leaf-size? :leaf-digest? :subtree-size?
                 :subtree-digest? :start-segment-id? :locators [names]}
    hash-group  {:data group-data :pointers [pointer]}
    node-data   {:subtree-size? :subtree-digest? :locators [names]
                 :nc-defs [nc-def]}
    nc-def      {:nc-id :schema :prefix [comps] :suffix-type :locators
                 :protocol-flags}
    node        {:data node-data :groups [hash-group] :pad? bytes}
    manifest    {:security-ctx? :node :encrypted-node? :auth-tag?}

  Encoding is deterministic and byte-identical with the C++ and Go
  implementations in this repository."
  (:require [icn-clj.tlv :as tlv]
            [flic.tlv :as ft]
            [flic.name :as name]))

(defn error
  "Throw a FLIC error."
  [msg]
  (throw (ex-info msg {:flic/error msg})))

;; ---------------------------------------------------------------------------
;; encoding
;; ---------------------------------------------------------------------------

(defn encode-locators
  "Locators TLV: a sequence of Link TLVs, each wrapping a Name TLV."
  ^bytes [locators]
  (tlv/tlv ft/locators
           (apply tlv/cat-bytes
                  (map #(tlv/tlv ft/link (name/encode %)) locators))))

(defn encode-nc-def
  "One NcDef TLV: NcId followed by the schema TLV."
  ^bytes [{:keys [nc-id schema prefix suffix-type locators protocol-flags]}]
  (let [loc (when (seq locators) (encode-locators locators))
        flg (when (seq protocol-flags) (tlv/tlv ft/protocol-flags protocol-flags))
        schema-bytes
        (condp = schema
          :hash (tlv/tlv ft/hash-schema
                         (apply tlv/cat-bytes (filter some? [loc flg])))
          :prefix (tlv/tlv ft/prefix-schema
                           (apply tlv/cat-bytes
                                  (filter some? [(name/encode prefix) loc flg])))
          :segmented (tlv/tlv ft/segmented-schema
                              (apply tlv/cat-bytes
                                     (filter some?
                                             [(name/encode prefix)
                                              (ft/block-int ft/suffix-type suffix-type)
                                              loc flg]))))]
    (tlv/tlv ft/nc-def
             (tlv/cat-bytes (ft/block-int ft/nc-id nc-id) schema-bytes))))

(defn encode-node-data
  "NodeData TLV value."
  ^bytes [{:keys [subtree-size subtree-digest locators nc-defs]}]
  (apply tlv/cat-bytes
         (filter some?
                 [(when subtree-size (ft/block-int ft/subtree-size subtree-size))
                  (when subtree-digest (ft/digest-block ft/subtree-digest subtree-digest))
                  (when (seq locators) (encode-locators locators))
                  (when (seq nc-defs) (apply tlv/cat-bytes (map encode-nc-def nc-defs)))])))

(defn encode-group-data
  "GroupData TLV value."
  ^bytes [{:keys [nc-id leaf-size leaf-digest subtree-size subtree-digest
                  start-segment-id locators]}]
  (apply tlv/cat-bytes
         (filter some?
                 [(when nc-id (ft/block-int ft/nc-id nc-id))
                  (when leaf-size (ft/block-int ft/leaf-size leaf-size))
                  (when leaf-digest (ft/digest-block ft/leaf-digest leaf-digest))
                  (when subtree-size (ft/block-int ft/subtree-size subtree-size))
                  (when subtree-digest (ft/digest-block ft/subtree-digest subtree-digest))
                  (when start-segment-id (ft/block-int ft/start-segment-id start-segment-id))
                  (when (seq locators) (encode-locators locators))])))

(defn- ptr-tlv
  "A Ptr TLV wrapping a HashValue (ImplicitSha256DigestComponent)."
  ^bytes [^bytes hash]
  (tlv/tlv ft/ptr (tlv/tlv ft/hash-value hash)))

(defn encode-hash-group
  "One HashGroup TLV."
  ^bytes [{:keys [data pointers]}]
  (let [group-data (encode-group-data data)
        annotated? (boolean (some #(or (:segment-id %) (:size %) (:link %)) pointers))
        ptrs (if annotated?
               (tlv/tlv ft/annotated-ptrs
                        (apply tlv/cat-bytes
                               (map (fn [{:keys [hash segment-id size link]}]
                                      (tlv/tlv ft/ptr-block
                                               (apply tlv/cat-bytes
                                                      (filter some?
                                                              [(when size (ft/block-int ft/size-annotation size))
                                                               (when segment-id (ft/block-int ft/segment-id-annotation segment-id))
                                                               (when link (tlv/tlv ft/link (name/encode link)))
                                                               (ptr-tlv hash)]))))
                                    pointers)))
               (tlv/tlv ft/ptrs (apply tlv/cat-bytes (map #(ptr-tlv (:hash %)) pointers))))]
    (tlv/tlv ft/hash-group
             (tlv/cat-bytes
              (when (pos? (alength group-data))
                (tlv/tlv ft/group-data group-data))
              ptrs))))

(defn encode-node-body
  "The Node TLV value (body without the Node header)."
  ^bytes [{:keys [data groups pad]}]
  (let [node-data (encode-node-data data)]
    (tlv/cat-bytes
     (when (pos? (alength node-data))
       (tlv/tlv ft/node-data node-data))
     (apply tlv/cat-bytes (map encode-hash-group groups))
     (when (seq pad) (tlv/tlv ft/pad pad)))))

(defn encode-node
  "One Node TLV."
  ^bytes [node]
  (tlv/tlv ft/node (encode-node-body node)))

(defn encode-manifest
  "Encode a plaintext manifest payload."
  ^bytes [{:keys [security-ctx encrypted-node auth-tag node]}]
  (when (or security-ctx encrypted-node auth-tag)
    (error "encode-manifest only supports plaintext manifests"))
  (encode-node node))

;; ---------------------------------------------------------------------------
;; decoding
;; ---------------------------------------------------------------------------

(defn- hash-value
  "Decode a HashValue element value into its 32 digest bytes."
  ^bytes [^bytes value]
  (when-not (= 32 (alength value))
    (error "FLIC hash value is not 32 bytes"))
  value)

(defn decode-locators
  [^bytes value]
  (keep (fn [{:keys [type value]}]
          (cond
            (= type ft/link)
            (let [{:keys [type value]} (tlv/read-tlv value 0)]
              (when-not (= type ft/name-tlv) (error "FLIC locator is not a Name"))
              (name/parse value))
            (= type ft/name-tlv) (name/parse value)
            :else nil))
        (tlv/walk value)))

(defn decode-nc-def
  [^bytes value]
  (let [fields (reduce
                (fn [acc {:keys [type value]}]
                  (condp = type
                    ft/nc-id (assoc acc :nc-id (ft/bytes->int value))
                    ft/hash-schema (assoc acc :schema :hash
                                          :schema-fields (reduce
                                                          (fn [m {:keys [type value]}]
                                                            (condp = type
                                                              ft/locators (assoc m :locators (decode-locators value))
                                                              ft/protocol-flags (assoc m :protocol-flags value)
                                                              m))
                                                          {} (tlv/walk value)))
                    ft/prefix-schema (assoc acc :schema :prefix
                                           :schema-fields (reduce
                                                           (fn [m {:keys [type value]}]
                                                             (condp = type
                                                               ft/name-tlv (assoc m :prefix (name/parse value))
                                                               ft/locators (assoc m :locators (decode-locators value))
                                                               ft/protocol-flags (assoc m :protocol-flags value)
                                                               m))
                                                           {} (tlv/walk value)))
                    ft/segmented-schema (assoc acc :schema :segmented
                                              :schema-fields (reduce
                                                              (fn [m {:keys [type value]}]
                                                                (condp = type
                                                                  ft/name-tlv (assoc m :prefix (name/parse value))
                                                                  ft/suffix-type (assoc m :suffix-type (ft/bytes->int value))
                                                                  ft/locators (assoc m :locators (decode-locators value))
                                                                  ft/protocol-flags (assoc m :protocol-flags value)
                                                                  m))
                                                              {} (tlv/walk value)))
                    acc))
                {} (tlv/walk value))]
    (when-not (and (:nc-id fields) (:schema fields))
      (error "incomplete FLIC NcDef"))
    (when (and (= :segmented (:schema fields))
               (zero? (:suffix-type (:schema-fields fields))))
      (error "segmented FLIC NcDef without suffix component type"))
    (merge {:nc-id (:nc-id fields)
            :schema (:schema fields)
            :locators []}
           (:schema-fields fields))))

(defn decode-node-data
  [^bytes value]
  (reduce
   (fn [acc {:keys [type value]}]
     (condp = type
       ft/subtree-size (assoc acc :subtree-size (ft/bytes->int value))
       ft/subtree-digest (assoc acc :subtree-digest (hash-value value))
       ft/locators (assoc acc :locators (decode-locators value))
       ft/nc-def (update acc :nc-defs (fnil conj []) (decode-nc-def value))
       acc))
   {:locators [] :nc-defs []}
   (tlv/walk value)))

(defn decode-group-data
  [^bytes value]
  (reduce
   (fn [acc {:keys [type value]}]
     (condp = type
       ft/nc-id (assoc acc :nc-id (ft/bytes->int value))
       ft/leaf-size (assoc acc :leaf-size (ft/bytes->int value))
       ft/leaf-digest (assoc acc :leaf-digest (hash-value value))
       ft/subtree-size (assoc acc :subtree-size (ft/bytes->int value))
       ft/subtree-digest (assoc acc :subtree-digest (hash-value value))
       ft/start-segment-id (assoc acc :start-segment-id (ft/bytes->int value))
       ft/locators (assoc acc :locators (decode-locators value))
       acc))
   {:locators []}
   (tlv/walk value)))

(defn decode-pointer-block
  [^bytes value]
  (let [{:keys [hash has-ptr?] :as ptr}
        (reduce
         (fn [acc {:keys [type value]}]
           (condp = type
             ft/size-annotation (assoc acc :size (ft/bytes->int value))
             ft/segment-id-annotation (assoc acc :segment-id (ft/bytes->int value))
             ft/link (assoc acc :link
                            (let [{:keys [type value]} (tlv/read-tlv value 0)]
                              (when-not (= type ft/name-tlv) (error "FLIC link is not a Name"))
                              (name/parse value)))
             ft/ptr (assoc acc :hash (hash-value
                                      (let [{:keys [type value]} (tlv/read-tlv value 0)]
                                        (when-not (= type ft/hash-value) (error "FLIC pointer is not a hash value"))
                                        value))
                           :has-ptr? true)
             acc))
         {} (tlv/walk value))]
    (when-not has-ptr? (error "FLIC pointer block without a pointer"))
    ptr))

(defn decode-hash-group
  [^bytes value]
  (let [{:keys [data pointers has-pointers?]}
        (reduce
         (fn [acc {:keys [type value]}]
           (condp = type
             ft/group-data (assoc acc :data (decode-group-data value))
             ft/ptrs (assoc acc :has-pointers? true
                            :pointers (keep
                                       (fn [{:keys [type value]}]
                                         (when (= type ft/ptr)
                                           {:hash (hash-value
                                                   (let [{:keys [type value]} (tlv/read-tlv value 0)]
                                                     (when-not (= type ft/hash-value) (error "FLIC pointer is not a hash value"))
                                                     value))}))
                                       (tlv/walk value)))
             ft/annotated-ptrs (assoc acc :has-pointers? true
                                      :pointers (mapv #(decode-pointer-block (:value %))
                                                      (filter #(= ft/ptr-block (:type %))
                                                              (tlv/walk value))))
             acc))
         {:data {:locators []} :pointers []}
         (tlv/walk value))]
    (when-not has-pointers? (error "FLIC HashGroup without pointers"))
    {:data data :pointers pointers}))

(defn decode-node
  [^bytes payload]
  (let [{:keys [data groups has-groups? pad]}
        (reduce
         (fn [acc {:keys [type value]}]
           (condp = type
             ft/node-data (assoc acc :data (decode-node-data value))
             ft/hash-group (assoc acc :has-groups? true
                                  :groups (conj (:groups acc) (decode-hash-group value)))
             ft/pad (assoc acc :pad value)
             acc))
         {:data {:locators [] :nc-defs []} :groups []}
         (tlv/walk payload))]
    (when-not has-groups? (error "FLIC Node without HashGroups"))
    {:data data :groups groups :pad pad}))

(defn decode-security-ctx
  [^bytes value]
  (let [{:keys [type value]} (tlv/read-tlv value 0)]
    (condp = type
      ft/aead-ctx
      (let [ctx (reduce
                 (fn [acc {:keys [type value]}]
                   (condp = type
                     ft/key-num (assoc acc :key-num (ft/bytes->int value))
                     ft/nonce (assoc acc :nonce value)
                     ft/aead-mode (assoc acc :mode (ft/bytes->int value))
                     ft/kdf-data (assoc acc :kdf
                                        (reduce (fn [m {:keys [type value]}]
                                                  (condp = type
                                                    ft/kdf-alg (assoc m :alg (ft/bytes->int value))
                                                    ft/kdf-info (assoc m :info value)
                                                    m))
                                                {} (tlv/walk value)))
                     acc))
                 {} (tlv/walk value))]
        (when-not (and (:key-num ctx) (:nonce ctx) (:mode ctx))
          (error "incomplete FLIC AEADCtx"))
        {:aead ctx})
      ft/rsa-oaep-ctx
      {:rsa-oaep (reduce (fn [acc {:keys [type value]}]
                           (condp = type
                             ft/key-num (assoc acc :key-num (ft/bytes->int value))
                             ft/nonce (assoc acc :nonce value)
                             ft/aead-mode (assoc acc :mode (ft/bytes->int value))
                             acc))
                         {} (tlv/walk value))}
      (error "unknown FLIC security context type"))))

(defn decode-manifest
  "Decode a manifest payload into a map.  Encrypted manifests carry
  :security-ctx, :encrypted-node, and :auth-tag with no :node."
  [^bytes payload]
  (let [{:keys [security-ctx node encrypted-node auth-tag has-node? has-encrypted?]}
        (reduce
         (fn [acc {:keys [type value]}]
           (condp = type
             ft/security-ctx (assoc acc :security-ctx (decode-security-ctx value))
             ft/node (assoc acc :node (decode-node value) :has-node? true)
             ft/encrypted-node (assoc acc :encrypted-node value :has-encrypted? true)
             ft/auth-tag (assoc acc :auth-tag value)
             acc))
         {} (tlv/walk payload))]
    (when (= has-node? has-encrypted?)
      (error "FLIC manifest must contain exactly one Node or EncryptedNode"))
    {:security-ctx security-ctx
     :node node
     :encrypted-node encrypted-node
     :auth-tag auth-tag}))
