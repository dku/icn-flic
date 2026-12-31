(ns flic.builder
  "FLIC collection builder: chunk application data, build a signed root with
  a leaf-only manifest tree, and emit Data packets that are byte-identical
  with the C++ and Go builders for the same options.  Pure functions over
  plain data: the only side effects live in the callers."
  (:require [icn-clj.tlv :as tlv]
            [flic.tlv :as ft]
            [flic.name :as name]
            [flic.data :as data]
            [flic.codec :as codec]
            [flic.crypto :as crypto])
  (:import [java.security MessageDigest]
           [java.util Arrays]))

(defn- sha256-of-range
  "SHA-256 of input[start,end)."
  ^bytes [^bytes input start end]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (.update md input start (- end start))
    (.digest md)))

(defn- object-name
  "The name of a data or manifest object under the chosen naming scheme."
  [prefix naming segment-type seg-id]
  (if (= naming :segmented)
    (name/append prefix (name/seg seg-id))
    prefix))

(defn- manifest-payload
  "Encode a manifest payload, optionally encrypting it."
  ^bytes [node encryption]
  (if encryption
    (crypto/encode-encrypted-manifest node
                                      {:key-num (:key-num encryption)
                                       :nonce (crypto/random-nonce)
                                       :mode (:mode encryption)}
                                      (:key encryption))
    (codec/encode-manifest {:node node})))

(defn- manifest-record
  "One manifest as a record map: wire, digest, byte range, segment id."
  [name-comps node encryption seg-id start-offset end-offset]
  (let [payload (manifest-payload node encryption)
        wire (data/make-data name-comps payload data/content-type-flic)]
    {:wire wire
     :digest (data/implicit-digest wire)
     :seg-id seg-id
     :start-offset start-offset
     :end-offset end-offset}))

(defn- build-level
  "Group records into one level of manifests.  Returns
  [new-records new-objects next-manifest-id]."
  [^bytes input records child-kind opts next-manifest-id]
  (let [fanout (case child-kind
                 :data (:data-ptrs-per-manifest opts)
                 :manifest (:manifest-ptrs-per-manifest opts))
        {:keys [naming manifest-prefix segment-type include-sizes
                include-digests encryption]} opts
        nc-id (case child-kind :data 1 :manifest 2)]
    (loop [start 0 acc [] new-objects [] next-id next-manifest-id]
      (if (>= start (count records))
        [acc new-objects next-id]
        (let [end (min (count records) (+ start fanout))
              slice (subvec records start end)
              first-rec (nth slice 0)
              last-rec (nth slice (dec (count slice)))
              start-offset (:start-offset first-rec)
              end-offset (:end-offset last-rec)
              group-data (cond-> {:nc-id nc-id :locators []}
                           (= naming :segmented)
                           (assoc :start-segment-id (:seg-id first-rec))
                           include-sizes
                           (assoc (case child-kind :data :leaf-size :subtree-size)
                                  (- end-offset start-offset))
                           include-digests
                           (assoc (case child-kind :data :leaf-digest :subtree-digest)
                                  (sha256-of-range input start-offset end-offset)))
              pointers (mapv (fn [{:keys [digest start-offset end-offset]}]
                               (cond-> {:hash digest}
                                 include-sizes
                                 (assoc :size (- end-offset start-offset))))
                             slice)
              node {:data (cond-> {:locators [] :nc-defs []}
                            true (assoc :subtree-size (- end-offset start-offset))
                            include-digests (assoc :subtree-digest
                                                   (sha256-of-range input start-offset end-offset)))
                    :groups [{:data group-data :pointers pointers}]}
              rec (manifest-record (object-name manifest-prefix naming segment-type next-id)
                                   node encryption next-id start-offset end-offset)]
          (recur end
                 (conj acc rec)
                 (conj new-objects (:wire rec))
                 (inc next-id)))))))

(defn build-collection
  "Build a FLIC collection for input.  Options:
    :chunk-size :data-ptrs-per-manifest :manifest-ptrs-per-manifest
    :naming (:segmented or :prefix)
    :data-prefix :manifest-prefix (component vectors)
    :segment-type :locators :include-sizes :include-digests
    :encryption {:key-num :key (32 bytes) :mode (crypto/aes-256-gcm)}
  Returns {:root wire :objects [wires] :root-name :root-digest :data-size
           :data-count :manifest-count}."
  [^bytes input opts]
  (let [opts (merge {:chunk-size 4096
                     :data-ptrs-per-manifest 32
                     :manifest-ptrs-per-manifest 32
                     :naming :segmented
                     :segment-type 0x32
                     :locators []
                     :include-sizes true
                     :include-digests true}
                    opts)
        {:keys [chunk-size data-ptrs-per-manifest manifest-ptrs-per-manifest
                naming data-prefix manifest-prefix segment-type locators
                include-sizes include-digests encryption]}
        opts
        data-size (alength input)]
    (when-not (and (pos? chunk-size) (pos? data-ptrs-per-manifest))
      (codec/error "invalid FLIC build options"))
    (when (< manifest-ptrs-per-manifest 2)
      (codec/error "manifest pointers per manifest must be at least 2"))
    (when (empty? data-prefix) (codec/error "data prefix is required"))
    (when (empty? manifest-prefix) (codec/error "manifest prefix is required"))
    (when (and encryption (not= 32 (alength (:key encryption))))
      (codec/error "AES-256-GCM requires a 32-byte key"))

    (let [chunk-count (max 1 (long (Math/ceil (/ data-size chunk-size))))
          data-records
          (mapv (fn [i]
                  (let [start (min (* i chunk-size) data-size)
                        end (min data-size (+ start chunk-size))
                        content (Arrays/copyOfRange input start end)
                        wire (data/make-data (object-name data-prefix naming segment-type i)
                                             content data/content-type-blob)]
                    {:wire wire
                     :digest (data/implicit-digest wire)
                     :seg-id i
                     :start-offset start
                     :end-offset end}))
                (range chunk-count))
          [leaves leaf-objects leaf-next-id] (build-level input data-records :data opts 0)
          [top top-objects next-manifest-id]
          (loop [current leaves objects [] next-id leaf-next-id]
            (if (= 1 (count current))
              [(first current) objects next-id]
              (let [[next-level new-objects new-next-id]
                    (build-level input current :manifest opts next-id)]
                (recur next-level (into objects new-objects) new-next-id))))
          root-seg-id next-manifest-id
          root-name (if (= naming :segmented)
                      (name/append manifest-prefix (name/seg root-seg-id))
                      (name/append manifest-prefix (name/gen "root")))
          nc-def (fn [nc-id schema prefix]
                   {:nc-id nc-id
                    :schema schema
                    :prefix prefix
                    :suffix-type segment-type
                    :locators locators})
          root-node
          {:data (cond-> {:locators locators
                          :nc-defs [(if (= naming :segmented)
                                      (nc-def 1 :segmented data-prefix)
                                      (nc-def 1 :prefix data-prefix))
                                    (if (= naming :segmented)
                                      (nc-def 2 :segmented manifest-prefix)
                                      (nc-def 2 :prefix manifest-prefix))]}
                   true (assoc :subtree-size data-size)
                   include-digests (assoc :subtree-digest (sha256-of-range input 0 data-size)))
           :groups
           [{:data (cond-> {:nc-id 2 :locators []}
                     (= naming :segmented) (assoc :start-segment-id (:seg-id top))
                     include-sizes (assoc :subtree-size (- (:end-offset top) (:start-offset top)))
                     include-digests (assoc :subtree-digest
                                            (sha256-of-range input (:start-offset top) (:end-offset top))))
             :pointers [(cond-> {:hash (:digest top)}
                          include-sizes (assoc :size (- (:end-offset top) (:start-offset top))))]}]}
          payload (manifest-payload root-node encryption)
          root (data/make-data root-name payload data/content-type-flic)
          manifest-count (count (concat leaf-objects top-objects))
          objects (vec (concat (map :wire data-records) leaf-objects top-objects [root]))]
      {:root root
       :objects objects
       :root-name root-name
       :root-digest (data/implicit-digest root)
       :data-size data-size
       :data-count (count data-records)
       :manifest-count manifest-count})))
