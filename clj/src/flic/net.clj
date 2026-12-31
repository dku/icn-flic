(ns flic.net
  "NDN network glue for the Clojure FLIC implementation, built on icn-clj
  faces.  Covers: Interest encoding with typed name components, packet
  parsing, NFD-style RIB registration against ndnd, and a serving loop.

  ndnd's management protocol (mgmt_2022): a control Interest
  /localhost/nfd/<module>/<verb>/<component whose value is a
  ControlParameters TLV> arriving on the app's face registers that face as
  the route's next hop.  ndnd does not require signed commands, so the
  registration here is a plain Interest.  Replies from the app may be bare
  L3 packets or LpPackets; the serving loop echoes a PitToken when the
  incoming packet carried one."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.lp :as lp]
            [icn-clj.face.stream :as stream]
            [icn-clj.consumer :as icn-consumer]
            [flic.name :as name]
            [flic.data :as data])
  (:import [java.util Random]))

(def interest-type 5)
(def nonce-type 0x0A)
(def lifetime-type 0x0C)
(def control-parameters 0x68)
(def control-response 0x65)
(def status-code 0x66)
(def status-text 0x67)

;; ---------------------------------------------------------------------------
;; packets
;; ---------------------------------------------------------------------------

(defn random-nonce
  "A random 4-byte Interest nonce."
  ^bytes []
  (let [b (byte-array 4)]
    (.nextBytes (Random.) b)
    b))

(defn encode-interest
  "Encode an Interest for [type value] name components (no CanBePrefix)."
  ^bytes [components]
  (tlv/tlv interest-type
           (tlv/cat-bytes
            (name/encode components)
            (tlv/tlv nonce-type (random-nonce))
            (tlv/tlv lifetime-type (tlv/nni 4000)))))

(defn- split-lp
  "Split an inbound packet into {:fragment bytes :token (or nil)}.  Bare L3
  packets pass through unchanged."
  [^bytes packet]
  (let [{:keys [type value]} (tlv/read-tlv packet 0)]
    (if (= type lp/LP-PACKET)
      {:fragment (some (fn [{:keys [type value]}] (when (= type lp/FRAGMENT) value))
                       (tlv/walk value))
       :token (some (fn [{:keys [type value]}] (when (= type lp/PIT-TOKEN) value))
                    (tlv/walk value))}
      {:fragment packet :token nil})))

(defn parse-interest-name
  "The [type value] name components of an Interest packet, or nil."
  [^bytes fragment]
  (when (and (bytes? fragment) (pos? (alength fragment)))
    (let [{:keys [type value]} (tlv/read-tlv fragment 0)]
      (when (= type interest-type)
        (some (fn [{:keys [type value]}]
                (when (= type 7) (name/parse value)))
              (tlv/walk value))))))

;; ---------------------------------------------------------------------------
;; RIB registration (NFD mgmt protocol, as implemented by ndnd)
;; ---------------------------------------------------------------------------

(defn- codec-status-error
  [msg]
  (throw (ex-info msg {:flic/error msg})))

(defn register-route!
  "Register prefix for this face with the forwarder.  Returns the status
  code from the ControlResponse, or throws on timeout/parse failure.

  A randomized ExpirationPeriod keeps the control Interest name unique: ndnd
  caches mgmt responses in its content store, and an identical register
  Interest would be answered from the cache without creating the route."
  [face prefix-comps]
  (let [expiry (+ 600000 (rand-int 60000))
        params-comp [8 (tlv/tlv control-parameters
                               (tlv/cat-bytes
                                (tlv/tlv 7 (name/components-bytes prefix-comps))
                                (tlv/tlv 0x6D (tlv/nni expiry))))]
        interest (encode-interest [[8 (tlv/utf8 "localhost")]
                                   [8 (tlv/utf8 "nfd")]
                                   [8 (tlv/utf8 "rib")]
                                   [8 (tlv/utf8 "register")]
                                   params-comp])
        {:keys [data]} (icn-consumer/fetch! {:face face
                                             :interest interest
                                             :retx 1
                                             :timeout-ms 3000})
        resp-data (data/parse-data (lp/unwrap data))]
    (let [resp (some (fn [{:keys [type value]}]
                       (when (= type control-response) value))
                     (tlv/walk (:content resp-data)))
          status (some (fn [{:keys [type value]}]
                         (when (= type status-code) (flic.tlv/bytes->int value)))
                       (tlv/walk resp))]
      (when (nil? status)
        (codec-status-error "forwarder returned no status code"))
      status)))

;; ---------------------------------------------------------------------------
;; serving
;; ---------------------------------------------------------------------------

(defn handle-packet
  "Handle one inbound packet against a store map (hex-name-key -> wire).
  Returns the Data bytes to send back (LP-wrapped when the packet carried a
  PitToken), or nil when the packet is not an Interest or the object is
  unknown."
  [store-map ^bytes packet]
  (let [{:keys [fragment token]} (split-lp packet)
        comps (parse-interest-name fragment)]
    (when comps
      (when-let [wire (or (get store-map (tlv/bytes->hex (name/encode comps)))
                          (let [last (peek comps)]
                            (when (and last (= name/implicit-digest-type (first last)))
                              (get store-map (tlv/bytes->hex (nth last 1))))))]
        (lp/wrap wire token)))))

(defn serve-forever!
  "Read packets from the face and answer store lookups.  Never returns."
  [face store-map]
  (loop []
    (when-let [packet (stream/receive! face)]
      (try
        (when-let [reply (handle-packet store-map packet)]
          (stream/send! face reply))
        (catch Exception e
          (binding [*out* *err*]
            (println (str "flic.serve: " (.getMessage e))))))
      (recur))))
