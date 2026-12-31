(ns flic.test-runner
  (:require [clojure.test :as t]
            [flic.flic-test]))

(defn -main
  [& _]
  (let [{:keys [fail error]} (t/run-tests 'flic.flic-test)]
    (shutdown-agents)
    (System/exit (if (and (zero? fail) (zero? error)) 0 1))))
