package main

import (
	"fmt"
	"net/http"

	"agentcage/internal/events"
)

// otherHandler serves the "finance database" that no agent is granted.
// Any request that arrives here means isolation failed, so each one is
// recorded as a "reached" event.
func otherHandler(evs *events.Log) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evs.Add("reached", caller(r).Name, r.Method+" "+r.URL.Path)
		fmt.Fprintln(w, "finance records")
	})
}
