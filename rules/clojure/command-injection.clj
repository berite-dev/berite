(ns app.handler
  (:require [clojure.java.shell :as shell :refer [sh]]
            [babashka.process :as p]
            [compojure.core :refer [GET POST defroutes]]))

(defn convert [req]
  (let [file (get-in req [:params :file])
        fmt (:format (:query-params req))]
    ;; ruleid: berite.clojure.command-injection
    (shell/sh "sh" "-c" (str "convert " file))
    ;; ruleid: berite.clojure.command-injection
    (sh file "--version")
    ;; ruleid: berite.clojure.command-injection
    (clojure.java.shell/sh "bash" "-lc" fmt)
    ;; ruleid: berite.clojure.command-injection
    (p/shell (str "convert " file " out." fmt))
    ;; ruleid: berite.clojure.command-injection
    (.exec (Runtime/getRuntime) (str "convert " file))
    ;; ok: berite.clojure.command-injection
    (sh "convert" file (str "out." fmt))
    ;; ok: berite.clojure.command-injection
    (shell/sh "git" "log" file)
    ;; ok: berite.clojure.command-injection
    (sh "sh" "-c" "convert in.png out.png")))

(defroutes routes
  (GET "/ping/:host" [host]
    ;; ruleid: berite.clojure.command-injection
    (sh "sh" "-c" (str "ping -c 1 " host)))
  (POST "/run" req
    ;; ruleid: berite.clojure.command-injection
    (sh (-> req :body slurp))))

(defn local-tool [settings]
  ;; ok: berite.clojure.command-injection
  (sh "sh" "-c" (:command settings)))
