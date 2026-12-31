(ns flic.cli
  "Command-line tools: flic-put, flic-get, flic-serve, flic-dump."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [icn-clj.tlv :as tlv]
            [icn-clj.lp :as lp]
            [icn-clj.face.stream :as stream]
            [icn-clj.consumer :as icn-consumer]
            [flic.tlv :as ft]
            [flic.name :as name]
            [flic.data :as data]
            [flic.codec :as codec]
            [flic.crypto :as crypto]
            [flic.builder :as builder]
            [flic.consumer :as consumer]
            [flic.net :as net]
            [flic.store :as store])
  (:import [java.io File]))

(defn- die
  [msg]
  (binding [*out* *err*]
    (println msg))
  (System/exit 1))

(defn- read-bytes
  ^bytes [path]
  (with-open [in (io/input-stream path)]
    (.readAllBytes in)))

(defn- write-bytes
  [path ^bytes bytes]
  (with-open [out (io/output-stream path)]
    (.write out bytes)))

(defn- parse-common-put-args
  "Parse flic-put options.  Returns {:opts .. :args [input store-dir]}."
  [args]
  (loop [args args
         opts {:chunk-size 4096
               :data-ptrs-per-manifest 32
               :manifest-ptrs-per-manifest 32
               :naming :segmented
               :include-sizes true
               :include-digests true}
         locators []
         enc nil
         positional []]
    (if (empty? args)
      {:opts (cond-> opts
               true (assoc :locators (mapv name/from-uri locators))
               enc (assoc :encryption (merge {:key-num 1} enc)))
       :args positional}
      (let [[flag & tail] args
            nextv (fn []
                    (when (empty? tail)
                      (die (str "missing value for " flag)))
                    (do [(first tail) (rest tail)]))]
        (case flag
          "--chunk" (let [[v r] (nextv)] (recur r (assoc opts :chunk-size (Long/parseLong v)) locators enc positional))
          "--data-ptrs" (let [[v r] (nextv)] (recur r (assoc opts :data-ptrs-per-manifest (Long/parseLong v)) locators enc positional))
          "--manifest-ptrs" (let [[v r] (nextv)] (recur r (assoc opts :manifest-ptrs-per-manifest (Long/parseLong v)) locators enc positional))
          "--data-prefix" (let [[v r] (nextv)] (recur r (assoc opts :data-prefix (name/from-uri v)) locators enc positional))
          "--manifest-prefix" (let [[v r] (nextv)] (recur r (assoc opts :manifest-prefix (name/from-uri v)) locators enc positional))
          "--locator" (let [[v r] (nextv)] (recur r opts (conj locators v) enc positional))
          "--naming" (let [[v r] (nextv)]
                       (case v
                         "segmented" (recur r (assoc opts :naming :segmented) locators enc positional)
                         "prefix" (recur r (assoc opts :naming :prefix) locators enc positional)
                         (die (str "unknown naming mode: " v))))
          "--no-sizes" (recur tail (assoc opts :include-sizes false) locators enc positional)
          "--no-digests" (recur tail (assoc opts :include-digests false) locators enc positional)
          "--key" (let [[v r] (nextv)]
                    (recur r opts locators
                           (assoc enc :key (tlv/hex->bytes v) :mode crypto/aes-256-gcm)
                           positional))
          "--key-num" (let [[v r] (nextv)]
                        (recur r opts locators
                               (assoc enc :key-num (Long/parseLong v))
                               positional))
          (if (str/starts-with? flag "--")
            (die (str "unknown option: " flag))
            (recur tail opts locators enc (conj positional flag))))))))

(defn- cmd-put
  [args]
  (let [{:keys [opts args]} (parse-common-put-args args)]
    (when-not (= 2 (count args))
      (die "Usage: flic-put [options] <input> <store-dir>"))
    (let [input (read-bytes (nth args 0))
          coll (builder/build-collection input opts)]
      (store/save-store! (nth args 1) coll opts)
      (println "root=" (name/to-uri (:root-name coll)))
      (println "digest=" (tlv/bytes->hex (:root-digest coll)))
      (println "data=" (:data-count coll) "manifests=" (:manifest-count coll)
               "bytes=" (:data-size coll)))))

(defn- open-face-uri
  [uri]
  (cond
    (str/starts-with? uri "tcp://")
    (let [[h p] (str/split (subs uri 6) #":")]
      (stream/open-tcp h (Long/parseLong p)))
    (str/starts-with? uri "unix://")
    (stream/open-unix (subs uri 7))
    :else (die (str "unknown face URI: " uri))))

(defn- network-fetcher
  "A FLIC consumer fetcher that expresses Interests over an icn-clj stream
  face.  The forwarder replies with LP-wrapped Data; unwrap before handing
  the bytes to the FLIC consumer."
  [face]
  (fn [name-comps]
    (lp/unwrap (:data (icn-consumer/fetch! {:face face
                                            :interest (net/encode-interest name-comps)
                                            :retx 1
                                            :timeout-ms 3000})))))

(defn- cmd-get
  [args]
  (loop [args args
         opts {:verify-implicit-digest? true :verify-digests? true :verify-sizes? true}
         key nil
         key-num 1
         ndn nil
         face "tcp://127.0.0.1:7373"
         positional []]
    (if (empty? args)
      (if ndn
        (do
          (when-not (= 1 (count positional))
            (die "Usage: flic-get --ndn <root-uri> [options] <output>"))
          (let [face (open-face-uri face)
                fetcher (network-fetcher face)
                root-wire (fetcher (name/from-ndn-uri ndn))
                opts (if key (assoc opts :aead-keys {key-num (tlv/hex->bytes key)}) opts)
                {:keys [content stats]} (consumer/fetch-collection root-wire fetcher opts)]
            (write-bytes (nth positional 0) content)
            (println "objects=" (:objects stats) "manifests=" (:manifests stats)
                     "bytes=" (:bytes stats))))
        (do
          (when-not (= 2 (count positional))
            (die "Usage: flic-get [options] <store-dir> <output>"))
          (let [{:keys [root store]} (store/load-store (nth positional 0))
                opts (if key (assoc opts :aead-keys {key-num (tlv/hex->bytes key)}) opts)
                {:keys [content stats]} (consumer/fetch-collection root (store/store-fetcher store) opts)]
            (write-bytes (nth positional 1) content)
            (println "objects=" (:objects stats) "manifests=" (:manifests stats)
                     "bytes=" (:bytes stats)))))
      (let [[flag & tail] args
            nextv (fn [] (when (empty? tail) (die (str "missing value for " flag)))
                         (do [(first tail) (rest tail)]))]
        (case flag
          "--no-verify" (recur tail (assoc opts :verify-implicit-digest? false
                                             :verify-digests? false
                                             :verify-sizes? false)
                               key key-num ndn face positional)
          "--key" (let [[v r] (nextv)] (recur r opts v key-num ndn face positional))
          "--key-num" (let [[v r] (nextv)] (recur r opts key (Long/parseLong v) ndn face positional))
          "--ndn" (let [[v r] (nextv)] (recur r opts key key-num v face positional))
          "--face" (let [[v r] (nextv)] (recur r opts key key-num ndn v positional))
          (recur tail opts key key-num ndn face (conj positional flag)))))))

(defn- cmd-serve
  [args]
  (loop [args args
         face "tcp://127.0.0.1:7373"
         prefixes []
         positional []]
    (if (empty? args)
      (do
        (when-not (= 1 (count positional))
          (die "Usage: flic-serve [options] <store-dir>"))
        (let [dir (nth positional 0)
              {:keys [store]} (store/load-store dir)
              face (open-face-uri face)
              prefixes (if (seq prefixes)
                         prefixes
                         (let [json (slurp (io/file dir "store.json"))
                               field (fn [f] (second (re-find (re-pattern (str "\"" f "\":\\s*\"([^\"]+)\"")) json)))]
                           [(field "dataPrefix") (field "manifestPrefix")]))]
          (doseq [p prefixes]
            (let [status (net/register-route! face (name/from-uri p))]
              (when-not (= status 200)
                (die (str "route registration failed for " p " (status " status ")")))
              (println (str "serving " p))
              (flush)))
          ;; icn-clj's fetch! leaves the socket SO timeout in place; reset it
          ;; so the serving loop blocks indefinitely.
          (stream/set-timeout! face 0)
          (net/serve-forever! face store)))
      (let [[flag & tail] args
            nextv (fn [] (when (empty? tail) (die (str "missing value for " flag)))
                         (do [(first tail) (rest tail)]))]
        (case flag
          "--face" (let [[v r] (nextv)] (recur r v prefixes positional))
          "--prefix" (let [[v r] (nextv)] (recur r face (conj prefixes v) positional))
          (recur tail face prefixes (conj positional flag)))))))

(defn- schema-name
  [schema]
  (case schema :hash "hash" :prefix "prefix" :segmented "segmented" "?"))

(defn- cmd-dump
  [args]
  (when-not (= 1 (count args))
    (die "Usage: flic-dump <data-file>"))
  (let [wire (read-bytes (nth args 0))
        d (data/parse-data wire)]
    (when-not d (die "not a Data packet"))
    (println "name:" (name/to-uri (:name d)))
    (println "contentSize:" (alength (:content d)))
    (when-not (data/manifest? d)
      (println "not a FLIC manifest")
      (System/exit 0))
    (let [m (codec/decode-manifest (:content d))]
      (when-let [aead (:aead (:security-ctx m))]
        (println "  security: AEAD keyNum=" (:key-num aead) "mode=" (:mode aead)
                 "nonce=" (tlv/bytes->hex (:nonce aead))))
      (when (:encrypted-node m)
        (println "  encryptedNode:" (alength (:encrypted-node m)) "bytes")
        (println "  authTag:" (alength (:auth-tag m)) "bytes")
        (System/exit 0))
      (let [node (:node m)]
        (println "  node: subtreeSize=" (or (:subtree-size (:data node)) "-")
                 (if-let [d (:subtree-digest (:data node))]
                   (str " subtreeDigest=" (tlv/bytes->hex d))
                   "")
                 "groups=" (count (:groups node)))
        (doseq [loc (:locators (:data node))]
          (println "  locator:" (name/to-uri loc)))
        (doseq [nc (:nc-defs (:data node))]
          (println "  ncdef: id=" (:nc-id nc) "schema=" (schema-name (:schema nc))
                   "prefix=" (name/to-uri (:prefix nc))
                   (if (= :segmented (:schema nc))
                     (format "suffixType=0x%x" (:suffix-type nc))
                     "")
                   "locators=" (count (:locators nc))))
        (doseq [[gi group] (map-indexed vector (:groups node))]
          (println "  group[" gi "]: ncId=" (or (:nc-id (:data group)) 0)
                   (if-let [s (:start-segment-id (:data group))] (str " startSegmentId=" s) "")
                   (if-let [s (:leaf-size (:data group))] (str " leafSize=" s) "")
                   (if-let [s (:subtree-size (:data group))] (str " subtreeSize=" s) "")
                   "pointers=" (count (:pointers group)))
          (doseq [[pi ptr] (map-indexed vector (:pointers group))]
            (println "    ptr[" pi "] " (tlv/bytes->hex (:hash ptr))
                     (if-let [s (:size ptr)] (str " size=" s) "")
                     (if-let [s (:segment-id ptr)] (str " seg=" s) "")
                     (if-let [l (:link ptr)] (str " link=" (name/to-uri l)) ""))))))))

(defn -main
  [& args]
  (try
    (case (first args)
      "put" (cmd-put (rest args))
      "get" (cmd-get (rest args))
      "serve" (cmd-serve (rest args))
      "dump" (cmd-dump (rest args))
      (do (binding [*out* *err*]
            (println "Usage: clojure -M:flic-put|:flic-get|:flic-serve|:flic-dump [options]"))
          (System/exit 2)))
    (catch clojure.lang.ExceptionInfo e
      (die (str "flic: " (or (-> e ex-data :flic/error) (.getMessage e)))))
    (catch Exception e
      (die (str "flic: " (.getMessage e))))))
