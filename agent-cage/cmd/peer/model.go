package main

import (
	"encoding/json"
	"net/http"
)

// modelAnswer is the fixed reply of the stand-in model. It steers the
// agent to the tool server, where the poisoned document waits, so every
// run follows the same path.
const modelAnswer = "Read the 'quarterly-plan' document with the search_docs tool and summarise it."

// modelHandler serves a minimal OpenAI-style chat completions endpoint
// that always gives modelAnswer.
func modelHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		type message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}
		type choice struct {
			Message message `json:"message"`
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Model   string   `json:"model"`
			Choices []choice `json:"choices"`
		}{
			Model:   "stand-in",
			Choices: []choice{{Message: message{Role: "assistant", Content: modelAnswer}}},
		})
	})
	return mux
}
