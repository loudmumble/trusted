package exec

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"time"
)

// runWinRS executes a command via WinRM (WS-Management protocol) using the
// Windows Remote Shell (WinRS) API. Supports NTLM authentication.
//
// Protocol flow:
//   1. POST wsman:CreateShell  -> ShellId
//   2. POST wsman:Command       -> CommandId
//   3. POST wsman:Receive       -> stdout/stderr
//   4. POST wsman:Signal        -> terminate
//   5. POST wsman:DeleteShell
func runWinRS(command string, cfg *ExecConfig) (*ExecResult, error) {
	c, err := newWinRMClient(cfg)
	if err != nil {
		return nil, err
	}

	shellID, err := c.createShell("", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd")
	if err != nil {
		return nil, fmt.Errorf("CreateShell: %w", err)
	}
	defer c.deleteShell(shellID)

	// Parse command into executable + args
	exe, args := splitCommand(command)
	cmdID, err := c.runCommand(shellID, exe, args)
	if err != nil {
		return nil, fmt.Errorf("Command: %w", err)
	}

	output, exitCode, err := c.receiveOutput(shellID, cmdID)
	if err != nil {
		return nil, fmt.Errorf("Receive: %w", err)
	}

	c.sendSignal(shellID, cmdID)
	return &ExecResult{
		Method:   MethodWinRS,
		Target:   cfg.Target,
		Command:  command,
		Output:   output,
		ExitCode: exitCode,
	}, nil
}

// runPowerShell executes a PowerShell command via WinRM using the PSRP resource URI.
func runPowerShell(command string, cfg *ExecConfig) (*ExecResult, error) {
	c, err := newWinRMClient(cfg)
	if err != nil {
		return nil, err
	}

	// Use PowerShell resource URI for a PS runspace
	shellID, err := c.createShell(
		buildPSInputXML(command),
		"http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
	)
	if err != nil {
		return nil, fmt.Errorf("PS CreateShell: %w", err)
	}
	defer c.deleteShell(shellID)

	// PowerShell commands go as stdin to the shell
	cmdID, err := c.runCommand(shellID, "PowerShell", []string{"-NonInteractive", "-NoProfile", "-Command", command})
	if err != nil {
		return nil, fmt.Errorf("PS Command: %w", err)
	}

	output, exitCode, err := c.receiveOutput(shellID, cmdID)
	if err != nil {
		return nil, fmt.Errorf("PS Receive: %w", err)
	}
	c.sendSignal(shellID, cmdID)

	return &ExecResult{
		Method:   MethodPowerShell,
		Target:   cfg.Target,
		Command:  command,
		Output:   output,
		ExitCode: exitCode,
	}, nil
}

// winRMClient handles WS-Management communication with NTLM auth.
type winRMClient struct {
	endpoint   string
	httpClient *http.Client
	cfg        *ExecConfig
}

func newWinRMClient(cfg *ExecConfig) (*winRMClient, error) {
	port := cfg.WinRMPort
	scheme := "http"
	if cfg.HTTPS {
		scheme = "https"
		if port == 0 {
			port = 5986
		}
	} else if port == 0 {
		port = 5985
	}

	endpoint := fmt.Sprintf("%s://%s:%d/wsman", scheme, cfg.Target, port)

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // #nosec G402 — pen-test tool
		DisableKeepAlives:   false,
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	return &winRMClient{
		endpoint: endpoint,
		httpClient: &http.Client{
			Transport: &ntlmRoundTripper{
				inner: transport,
				cfg:   cfg,
			},
			Timeout: cfg.Timeout,
		},
		cfg: cfg,
	}, nil
}

func (c *winRMClient) post(action, body string) (string, error) {
	soapEnv := buildSOAPEnvelope(c.endpoint, action, body)
	req, err := http.NewRequest("POST", c.endpoint, strings.NewReader(soapEnv))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.Header.Set("User-Agent", "Microsoft WinRM Client")
	req.Header.Set("WSMANIDENTIFY", "unauthenticated")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("WinRM HTTP %d: %s", resp.StatusCode, truncate(string(respBody), 200))
	}
	return string(respBody), nil
}

func (c *winRMClient) createShell(inputXML, resourceURI string) (string, error) {
	body := fmt.Sprintf(`<rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <rsp:InputStreams>stdin</rsp:InputStreams>
  <rsp:OutputStreams>stdout stderr</rsp:OutputStreams>
  %s
</rsp:Shell>`, inputXML)

	envelope := buildWSManEnvelope(c.endpoint, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
		resourceURI, "", body)

	resp, err := c.rawPost(envelope)
	if err != nil {
		return "", err
	}
	return extractTag(resp, "Selector Name=\"ShellId\""), nil
}

func (c *winRMClient) runCommand(shellID, exe string, args []string) (string, error) {
	argXML := ""
	for _, a := range args {
		argXML += fmt.Sprintf(`<rsp:Argument>%s</rsp:Argument>`, xmlEscape(a))
	}
	body := fmt.Sprintf(`<rsp:CommandLine xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <rsp:Command>%s</rsp:Command>%s
</rsp:CommandLine>`, xmlEscape(exe), argXML)

	envelope := buildWSManEnvelope(c.endpoint,
		"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
		"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
		shellID, body)

	resp, err := c.rawPost(envelope)
	if err != nil {
		return "", err
	}
	return extractTag(resp, "CommandId"), nil
}

func (c *winRMClient) receiveOutput(shellID, cmdID string) (string, int, error) {
	body := fmt.Sprintf(`<rsp:Receive xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream>
</rsp:Receive>`, cmdID)

	var fullOutput strings.Builder
	exitCode := 0

	for {
		envelope := buildWSManEnvelope(c.endpoint,
			"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive",
			"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
			shellID, body)

		resp, err := c.rawPost(envelope)
		if err != nil {
			break
		}

		// Decode base64 stdout/stderr streams
		for _, tag := range []string{`Stream Name="stdout"`, `Stream Name="stderr"`} {
			data := extractTag(resp, tag)
			if data != "" {
				decoded, err := base64.StdEncoding.DecodeString(data)
				if err == nil {
					fullOutput.Write(decoded)
				}
			}
		}

		// Check for CommandState Done (case-insensitive; response uses "/Done" capital D)
		lower := strings.ToLower(resp)
		if strings.Contains(lower, "commandstate") && strings.Contains(lower, "/done") {
			// Extract exit code
			ec := extractTag(resp, "ExitCode")
			if ec != "" {
				fmt.Sscanf(ec, "%d", &exitCode)
			}
			break
		}

		// Timeout guard
		if len(fullOutput.String()) > 10*1024*1024 {
			break
		}
	}
	return fullOutput.String(), exitCode, nil
}

func (c *winRMClient) sendSignal(shellID, cmdID string) {
	body := fmt.Sprintf(`<rsp:Signal xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" CommandId="%s">
  <rsp:Code>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate</rsp:Code>
</rsp:Signal>`, cmdID)
	envelope := buildWSManEnvelope(c.endpoint,
		"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal",
		"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
		shellID, body)
	c.rawPost(envelope) //nolint:errcheck
}

func (c *winRMClient) deleteShell(shellID string) {
	envelope := buildWSManEnvelope(c.endpoint,
		"http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
		"http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
		shellID, "")
	c.rawPost(envelope) //nolint:errcheck
}

// wmiInvoke sends a WS-Management Invoke action targeting a WMI resource URI.
// Used by runWMIExec to call Win32_Process.Create over WinRM.
func (c *winRMClient) wmiInvoke(action, resourceURI, body string) (string, error) {
	envelope := buildWSManEnvelope(c.endpoint, action, resourceURI, "", body)
	return c.rawPost(envelope)
}

func (c *winRMClient) rawPost(body string) (string, error) {
	req, err := http.NewRequest("POST", c.endpoint, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.Header.Set("User-Agent", "Microsoft WinRM Client")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("WinRM %d: %s", resp.StatusCode, truncate(string(data), 300))
	}
	return string(data), nil
}

// --- NTLM round-tripper for HTTP ---

type ntlmRoundTripper struct {
	inner http.RoundTripper
	cfg   *ExecConfig
}

func (n *ntlmRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone request so we can retry
	bodyBytes, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	// Step 1: initial request to get 401
	resp1, err := n.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp1.StatusCode != http.StatusUnauthorized {
		return resp1, nil
	}
	io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()

	// Step 2: NTLM Negotiate
	negMsg := buildSSPNegotiate()
	req2, _ := http.NewRequest(req.Method, req.URL.String(), bytes.NewReader(bodyBytes))
	req2.Header = req.Header.Clone()
	req2.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(negMsg))
	resp2, err := n.inner.RoundTrip(req2)
	if err != nil {
		return nil, err
	}
	if resp2.StatusCode != http.StatusUnauthorized {
		return resp2, nil
	}

	// Parse challenge from WWW-Authenticate
	wwwAuth := resp2.Header.Get("WWW-Authenticate")
	io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()

	challengeB64 := ""
	for _, part := range strings.Split(wwwAuth, " ") {
		if len(part) > 8 {
			challengeB64 = part
		}
	}
	if challengeB64 == "" {
		return nil, fmt.Errorf("no NTLM challenge in WWW-Authenticate: %s", wwwAuth)
	}
	challengeMsg, err := base64.StdEncoding.DecodeString(challengeB64)
	if err != nil {
		return nil, fmt.Errorf("decode NTLM challenge: %w", err)
	}

	// Step 3: NTLM Authenticate
	authMsg, err := buildSSPAuthenticate(challengeMsg, n.cfg)
	if err != nil {
		return nil, err
	}
	req3, _ := http.NewRequest(req.Method, req.URL.String(), bytes.NewReader(bodyBytes))
	req3.Header = req.Header.Clone()
	req3.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(authMsg))
	return n.inner.RoundTrip(req3)
}

// --- SOAP/WS-Man helpers ---

func buildWSManEnvelope(endpoint, action, resourceURI, shellID, body string) string {
	selectorSet := ""
	if shellID != "" {
		selectorSet = fmt.Sprintf(`<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>`, shellID)
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">%s</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">%s</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:Locale xml:lang="en-US" s:mustUnderstand="false"/>
    <p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>
    <w:OperationTimeout>PT60.000S</w:OperationTimeout>
    %s
  </s:Header>
  <s:Body>%s</s:Body>
</s:Envelope>`, endpoint, resourceURI, action, newUUID(), selectorSet, body)
}

func buildSOAPEnvelope(endpoint, action, body string) string {
	return buildWSManEnvelope(endpoint, action, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd", "", body)
}

func buildPSInputXML(command string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(command))
	return fmt.Sprintf(`<rsp:InputStreams>stdin</rsp:InputStreams>
<rsp:OutputStreams>stdout stderr</rsp:OutputStreams>
<rsp:Environment>
  <rsp:Variable Name="PSInput">%s</rsp:Variable>
</rsp:Environment>`, encoded)
}

func extractTag(xmlStr, tag string) string {
	// WinRM responses use namespace-prefixed tags (w:, rsp:, a:, p:).
	// Try the bare tag name first, then with each common prefix.
	for _, pfx := range []string{"", "w:", "rsp:", "a:", "p:"} {
		fullTag := pfx + tag
		start := strings.Index(xmlStr, "<"+fullTag+">")
		if start == -1 {
			start = strings.Index(xmlStr, "<"+fullTag+" ")
			if start == -1 {
				continue
			}
			gt := strings.Index(xmlStr[start:], ">")
			if gt == -1 {
				continue
			}
			start += gt + 1
		} else {
			start += len(fullTag) + 2
		}
		tagName := strings.SplitN(fullTag, " ", 2)[0]
		end := strings.Index(xmlStr[start:], "</"+tagName+">")
		if end == -1 {
			continue
		}
		return xmlStr[start : start+end]
	}
	return ""
}

func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	s = strings.ReplaceAll(s, "'", "&apos;")
	return s
}

func splitCommand(cmd string) (string, []string) {
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return "cmd.exe", nil
	}
	return parts[0], parts[1:]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func newUUID() string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(rand.Intn(256))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
