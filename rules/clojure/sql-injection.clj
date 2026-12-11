(ns app.users
  (:require [clojure.java.jdbc :as jdbc]
            [next.jdbc :as njdbc]
            [next.jdbc.sql :as sql]))

(defn find-user [db request]
  (let [name (get-in request [:params :name])
        order (:sort (:query-params request))]
    ;; ruleid: berite.clojure.sql-injection
    (jdbc/query db [(str "SELECT * FROM users WHERE name = '" name "'")])
    ;; ruleid: berite.clojure.sql-injection
    (njdbc/execute! db [(format "SELECT * FROM users ORDER BY %s" order)])
    ;; ruleid: berite.clojure.sql-injection
    (jdbc/db-do-commands db (str "DELETE FROM users WHERE name = '" name "'"))
    ;; ruleid: berite.clojure.sql-injection
    (sql/query db [(str "SELECT * FROM users WHERE name = '" name "'")])
    ;; ok: berite.clojure.sql-injection
    (jdbc/query db ["SELECT * FROM users WHERE name = ?" name])
    ;; ok: berite.clojure.sql-injection
    (njdbc/execute-one! db ["SELECT * FROM users WHERE name = ?" name])
    ;; ok: berite.clojure.sql-injection
    (jdbc/execute! db ["DELETE FROM sessions WHERE expired"])))

(defn report [db table]
  ;; ok: berite.clojure.sql-injection
  (jdbc/query db [(str "SELECT count(*) FROM " table)]))
