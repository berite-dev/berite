(ns app.handler
  (:require [clojure.edn :as edn]))

(defn filter-handler [request]
  (let [expr (get-in request [:params "filter"])
        body (slurp (:body request))]
    ;; ruleid: berite.clojure.code-injection
    (read-string expr)
    ;; ruleid: berite.clojure.code-injection
    (load-string body)
    ;; ruleid: berite.clojure.code-injection
    (eval (edn/read-string expr))
    ;; ruleid: berite.clojure.code-injection
    (clojure.core/read-string {:read-cond :allow} body)
    ;; ok: berite.clojure.code-injection
    (edn/read-string expr)
    ;; ok: berite.clojure.code-injection
    (read-string "{:a 1}")))

(defn load-config [path]
  ;; ok: berite.clojure.code-injection
  (read-string (slurp path)))
