package trustedapplication

import aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"

const protocolKind = "anv-guarded-application-session-1"

type hello struct {
	Kind          string           `json:"kind"`
	Version       int              `json:"version"`
	Nonce         string           `json:"nonce"`
	RequestSHA256 string           `json:"request_sha256"`
	Receipt       string           `json:"receipt"`
	Worker        aa.WorkerBinding `json:"worker"`
	Approval      aa.Proof         `json:"approval"`
}
type ready struct {
	Kind          string              `json:"kind"`
	Version       int                 `json:"version"`
	Nonce         string              `json:"nonce"`
	RequestSHA256 string              `json:"request_sha256"`
	Receipt       string              `json:"receipt"`
	Worker        aa.WorkerBinding    `json:"worker"`
	Bootstrap     aa.BootstrapRequest `json:"bootstrap"`
}
type result struct {
	Kind          string `json:"kind"`
	Version       int    `json:"version"`
	Nonce         string `json:"nonce"`
	RequestSHA256 string `json:"request_sha256"`
	Receipt       string `json:"receipt"`
	Succeeded     bool   `json:"succeeded"`
}
