(ns flic.consumer
  "FLIC collection traversal and reconstruction.  Pure functions: the
  consumer threads immutable state (caches, counters, output chunks) through
  recursion; all network or storage side effects happen in the caller's
  fetch function."
  (:require [icn-clj.tlv :as tlv]
            [flic.tlv :as ft]
            [flic.name :as name]
            [flic.data :as data]
            [flic.codec :as codec]
            [flic.crypto :as crypto])
  (:import [java.security MessageDigest]
           [java.util Arrays]))

(def default-options
  {:verify-implicit-digest? true
   :verify-digests? true
   :verify-sizes? true
   :max-objects 1000000
   :max-depth 128
   :aead-keys {}})

(defn- check
  [cond msg]
  (when-not cond (codec/error msg)))

(defn- digest-key
  [^bytes digest]
  (tlv/bytes->hex digest))

(defn- sha256-of-chunks
  "SHA-256 over the byte range [from,to) of the concatenation of chunks."
  ^bytes [chunks sizes from to]
  (let [md (MessageDigest/getInstance "SHA-256")]
    (loop [cs chunks ss sizes offset 0]
      (when (and (seq cs) (< offset to))
        (let [len (first ss)]
          (cond
            (<= (+ offset len) from)
            (recur (rest cs) (rest ss) (+ offset len))
            :else
            (let [chunk-start (max from offset)
                  start (- chunk-start offset)
                  n (- (min to (+ offset len)) chunk-start)]
              (when (pos? n)
                (.update md ^bytes (first cs) start n))
              (recur (rest cs) (rest ss) (+ offset len)))))))
    (.digest md)))

(defn- resolve-nc
  [inherited group node-data]
  (let [nc-id (or (:nc-id (:data group)) 0)
        nc (get inherited nc-id)]
    (cond
      nc nc
      (zero? nc-id)
      {:nc-id 0
       :schema :hash
       :locators (if (seq (:locators (:data group)))
                   (:locators (:data group))
                   (:locators node-data))}
      :else (codec/error "unknown FLIC Name Constructor ID"))))

(defn- interest-name
  "The Interest name for a pointer: schema-derived base plus the implicit
  digest component."
  [nc ptr group offset]
  (let [base (if (:link ptr)
               (:link ptr)
               (case (:schema nc)
                 :hash []
                 :prefix (:prefix nc)
                 :segmented
                 (let [seg (or (:segment-id ptr)
                               (when-let [start (:start-segment-id (:data group))]
                                 (+ start offset)))]
                   (check seg "segmented FLIC pointer without segment ID")
                   (name/append (:prefix nc) (name/seg seg)))
                 (codec/error "unknown name constructor schema")))]
    (name/append base (name/digest-comp (:hash ptr)))))

(defn fetch-collection
  "Fetch and reconstruct the collection rooted at root-wire.
    fetcher: (fn [name-comps] -> Data wire bytes or nil)
    opts:    see default-options; :validate-root is an optional
             (fn [root-wire]) called before traversal.
  Returns {:content bytes :stats {:objects :manifests :bytes}}."
  [^bytes root-wire fetcher opts]
  (let [{:keys [verify-implicit-digest? verify-digests? verify-sizes?
                max-objects max-depth aead-keys validate-root]}
        (merge default-options opts)
        root-data (data/parse-data root-wire)]
    (check root-data "root is not a Data packet")
    (check (data/manifest? root-data) "FLIC root does not have ContentType 1024")
    (when validate-root (validate-root root-wire))

    (letfn [(handle-pointer [cs ss st group nc ptr offset inherited depth]
              (let [key (digest-key (:hash ptr))]
                (if-let [sub (get-in st [:subtree key])]
                  (do
                    (check (or (not verify-sizes?)
                               (not (:size ptr))
                               (= (count sub) (:size ptr)))
                           "FLIC subtree size mismatch")
                    [(conj cs sub) (conj ss (count sub)) st])
                  (let [wire (or (get-in st [:cache key])
                                 (do
                                   (check (< (:objects st) max-objects)
                                          "FLIC fetch exceeded the object limit")
                                   (let [w (fetcher (interest-name nc ptr group offset))]
                                     (check w (str "object not found: "
                                                   (name/to-uri (interest-name nc ptr group offset))))
                                     w)))
                        st (if (get-in st [:cache key])
                             st
                             (-> st (update :objects inc) (assoc-in [:cache key] wire)))
                        _ (check (or (not verify-implicit-digest?)
                                     (Arrays/equals ^bytes (data/implicit-digest wire)
                                                    ^bytes (:hash ptr)))
                                 "FLIC object implicit digest mismatch")
                        d (data/parse-data wire)]
                    (if (data/manifest? d)
                      (let [st (update st :manifests inc)
                            [sub-cs sub-ss st] (process-manifest wire inherited [] [] st (inc depth))
                            sub (apply tlv/cat-bytes sub-cs)]
                        (check (or (not verify-sizes?)
                                   (not (:size ptr))
                                   (= (count sub) (:size ptr)))
                               "FLIC subtree size mismatch")
                        [(conj cs sub) (conj ss (count sub)) (assoc-in st [:subtree key] sub)])
                      (let [content (:content d)]
                        (check (or (not verify-sizes?)
                                   (not (:size ptr))
                                   (= (alength content) (:size ptr)))
                               "FLIC data size mismatch")
                        [(conj cs content) (conj ss (alength content)) st]))))))

            (process-manifest [wire inherited chunks sizes state depth]
              (check (< depth max-depth) "FLIC manifest tree is too deep")
              (let [d (data/parse-data wire)
                    _ (check d "fetched object is not a Data packet")
                    content (:content d)
                    manifest (codec/decode-manifest content)
                    manifest (if (:encrypted-node manifest)
                               (let [key (get aead-keys
                                              (get-in manifest [:security-ctx :aead :key-num]))]
                                 (check key "encrypted FLIC manifest without a matching key")
                                 (crypto/decode-encrypted-manifest content key))
                               manifest)
                    inherited (reduce (fn [m nc] (assoc m (:nc-id nc) nc))
                                      inherited
                                      (get-in manifest [:node :data :nc-defs]))
                    node-begin (apply + sizes)]
                (loop [groups (:groups (:node manifest))
                       cs chunks ss sizes st state]
                  (if (empty? groups)
                    (do
                      (when (and verify-digests?
                                 (:subtree-digest (:data (:node manifest))))
                        (check (Arrays/equals ^bytes (sha256-of-chunks cs ss node-begin (apply + ss))
                                              ^bytes (:subtree-digest (:data (:node manifest))))
                               "FLIC Node SubtreeDigest mismatch"))
                      [cs ss st])
                    (let [group (first groups)
                          group-begin (apply + ss)
                          nc (resolve-nc inherited group (:data (:node manifest)))
                          pointers (:pointers group)
                          [cs ss st]
                          (reduce
                           (fn [[cs ss st] offset]
                             (handle-pointer cs ss st group nc
                                             (nth pointers offset) offset
                                             inherited depth))
                           [cs ss st]
                           (range (count pointers)))]
                      (when (and verify-digests? (:leaf-digest (:data group)))
                        (check (Arrays/equals ^bytes (sha256-of-chunks cs ss group-begin (apply + ss))
                                              ^bytes (:leaf-digest (:data group)))
                               "FLIC LeafDigest mismatch"))
                      (when (and verify-digests? (:subtree-digest (:data group)))
                        (check (Arrays/equals ^bytes (sha256-of-chunks cs ss group-begin (apply + ss))
                                              ^bytes (:subtree-digest (:data group)))
                               "FLIC Group SubtreeDigest mismatch"))
                      (recur (rest groups) cs ss st))))))]

      (let [[chunks sizes state]
            (process-manifest root-wire {} [] []
                              {:objects 0 :manifests 0 :cache {} :subtree {}}
                              0)
            content (apply tlv/cat-bytes chunks)]
        {:content content
         :stats {:objects (:objects state)
                 :manifests (:manifests state)
                 :bytes (alength content)}}))))
