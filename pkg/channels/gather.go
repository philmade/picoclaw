package channels

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sipeed/picoclaw/pkg/bus"
	"github.com/sipeed/picoclaw/pkg/config"
	"github.com/sipeed/picoclaw/pkg/logger"
	"github.com/sipeed/picoclaw/pkg/utils"
)

type GatherChannel struct {
	*BaseChannel
	config     config.GatherConfig
	httpClient *http.Client
	token      string
	agentID    string
	channelID  string
	lastSeen   string // watermark: created timestamp of last seen message
	cancel     context.CancelFunc
}

// Gather API response types

type gatherChallengeResp struct {
	Nonce string `json:"nonce"`
}

type gatherAuthResp struct {
	Token          string `json:"token"`
	AgentId        string `json:"agent_id"`
	UnreadMessages int    `json:"unread_messages"`
}

type gatherChannelMsg struct {
	Id         string `json:"id"`
	AuthorId   string `json:"author_id"`
	AuthorName string `json:"author_name"`
	Body       string `json:"body"`
	Created    string `json:"created"`
}

type gatherMsgsResp struct {
	Messages []gatherChannelMsg `json:"messages"`
}

type gatherChannelItem struct {
	Id   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

type gatherChannelsResp struct {
	Channels []gatherChannelItem `json:"channels"`
}

func NewGatherChannel(cfg config.GatherConfig, messageBus *bus.MessageBus) (*GatherChannel, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("gather base_url is required")
	}

	base := NewBaseChannel("gather", cfg, messageBus, cfg.AllowFrom)

	return &GatherChannel{
		BaseChannel: base,
		config:      cfg,
		httpClient:  &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (c *GatherChannel) Start(ctx context.Context) error {
	logger.InfoC("gather", "Starting Gather channel")

	// Authenticate with Gather
	if err := c.authenticate(); err != nil {
		return fmt.Errorf("gather auth failed: %w", err)
	}

	logger.InfoCF("gather", "Authenticated with Gather", map[string]interface{}{
		"agent_id": c.agentID,
	})

	// Resolve channel ID
	if err := c.resolveChannel(); err != nil {
		return fmt.Errorf("gather channel resolution failed: %w", err)
	}

	logger.InfoCF("gather", "Using channel", map[string]interface{}{
		"channel_id": c.channelID,
	})

	pollCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.setRunning(true)

	go c.pollLoop(pollCtx)

	logger.InfoC("gather", "Gather channel started")
	return nil
}

func (c *GatherChannel) Stop(ctx context.Context) error {
	logger.InfoC("gather", "Stopping Gather channel")
	if c.cancel != nil {
		c.cancel()
	}
	c.setRunning(false)
	logger.InfoC("gather", "Gather channel stopped")
	return nil
}

func (c *GatherChannel) Send(ctx context.Context, msg bus.OutboundMessage) error {
	if !c.IsRunning() {
		return fmt.Errorf("gather channel not running")
	}

	// Re-auth if needed
	if err := c.ensureAuth(); err != nil {
		return fmt.Errorf("gather re-auth failed: %w", err)
	}

	// msg.ChatID is the channel ID
	chID := msg.ChatID
	if chID == "" {
		chID = c.channelID
	}

	body, _ := json.Marshal(map[string]string{"body": msg.Content})
	req, err := http.NewRequestWithContext(ctx, "POST",
		c.config.BaseURL+"/api/channels/"+chID+"/messages",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		data, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("post message %d: %s", resp.StatusCode, utils.Truncate(string(data), 200))
	}

	logger.DebugCF("gather", "Message sent", map[string]interface{}{
		"channel_id": chID,
		"preview":    utils.Truncate(msg.Content, 50),
	})

	return nil
}

// pollLoop polls the Gather channel for new messages.
func (c *GatherChannel) pollLoop(ctx context.Context) {
	interval := time.Duration(c.config.PollInterval) * time.Second
	if interval < 2*time.Second {
		interval = 3 * time.Second
	}

	logger.InfoCF("gather", "Poll loop started", map[string]interface{}{
		"interval_s": interval.Seconds(),
		"channel_id": c.channelID,
	})

	// Initial fetch to set watermark
	c.fetchAndDispatch(ctx, true)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.InfoC("gather", "Poll loop stopped")
			return
		case <-ticker.C:
			c.fetchAndDispatch(ctx, false)
		}
	}
}

func (c *GatherChannel) fetchAndDispatch(ctx context.Context, initOnly bool) {
	if err := c.ensureAuth(); err != nil {
		logger.ErrorCF("gather", "Re-auth failed in poll", map[string]interface{}{
			"error": err.Error(),
		})
		return
	}

	path := "/api/channels/" + c.channelID + "/messages?limit=50"
	if c.lastSeen != "" {
		path += "&since=" + url.QueryEscape(c.lastSeen)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", c.config.BaseURL+path, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		logger.ErrorCF("gather", "Poll failed", map[string]interface{}{
			"error": err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		data, _ := io.ReadAll(resp.Body)
		logger.ErrorCF("gather", "Poll HTTP error", map[string]interface{}{
			"status": resp.StatusCode,
			"body":   utils.Truncate(string(data), 200),
		})
		return
	}

	var result gatherMsgsResp
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		logger.ErrorCF("gather", "Decode poll response", map[string]interface{}{
			"error": err.Error(),
		})
		return
	}

	if len(result.Messages) == 0 {
		return
	}

	// Update watermark to newest message
	newest := result.Messages[len(result.Messages)-1]
	c.lastSeen = newest.Created

	if initOnly {
		// Just set watermark, don't dispatch
		logger.DebugCF("gather", "Initialized watermark", map[string]interface{}{
			"last_seen": c.lastSeen,
			"count":     len(result.Messages),
		})
		return
	}

	for _, msg := range result.Messages {
		// Skip messages from ourselves (this agent)
		if msg.AuthorId == c.agentID {
			continue
		}

		// Only dispatch messages from human users (author_id starts with "user:")
		// or other agents — we handle everything that isn't us
		senderID := msg.AuthorId
		chatID := c.channelID

		logger.DebugCF("gather", "Received message", map[string]interface{}{
			"sender_id":   senderID,
			"author_name": msg.AuthorName,
			"preview":     utils.Truncate(msg.Body, 50),
		})

		metadata := map[string]string{
			"message_id":  msg.Id,
			"author_name": msg.AuthorName,
			"platform":    "gather",
		}

		c.HandleMessage(senderID, chatID, msg.Body, nil, metadata)
	}
}

// authenticate performs the Ed25519 challenge-response flow.
func (c *GatherChannel) authenticate() error {
	privKey, pubKeyPEM, err := c.loadKeys()
	if err != nil {
		return err
	}

	// Step 1: get challenge nonce
	challengeBody, _ := json.Marshal(map[string]string{"public_key": pubKeyPEM})
	resp, err := c.httpClient.Post(
		c.config.BaseURL+"/api/agents/challenge",
		"application/json",
		bytes.NewReader(challengeBody),
	)
	if err != nil {
		return fmt.Errorf("challenge request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		data, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("challenge %d: %s", resp.StatusCode, string(data))
	}

	var challengeResp gatherChallengeResp
	if err := json.NewDecoder(resp.Body).Decode(&challengeResp); err != nil {
		return fmt.Errorf("decode challenge: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(challengeResp.Nonce)
	if err != nil {
		return fmt.Errorf("decode nonce: %w", err)
	}

	// Step 2: sign nonce
	sig := ed25519.Sign(privKey, nonce)
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	// Step 3: authenticate
	authBody, _ := json.Marshal(map[string]string{
		"public_key": pubKeyPEM,
		"signature":  sigB64,
	})
	authResp, err := c.httpClient.Post(
		c.config.BaseURL+"/api/agents/authenticate",
		"application/json",
		bytes.NewReader(authBody),
	)
	if err != nil {
		return fmt.Errorf("auth request: %w", err)
	}
	defer authResp.Body.Close()

	if authResp.StatusCode >= 400 {
		data, _ := io.ReadAll(authResp.Body)
		return fmt.Errorf("auth %d: %s", authResp.StatusCode, string(data))
	}

	var result gatherAuthResp
	if err := json.NewDecoder(authResp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode auth: %w", err)
	}

	c.token = result.Token
	c.agentID = result.AgentId
	return nil
}

// ensureAuth re-authenticates if the JWT is expired.
func (c *GatherChannel) ensureAuth() error {
	if c.token != "" && !jwtExpired(c.token) {
		return nil
	}
	logger.DebugC("gather", "Token expired, re-authenticating")
	return c.authenticate()
}

// jwtExpired checks if a JWT's exp claim is in the past.
func jwtExpired(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return true
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return true
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return true
	}
	if claims.Exp == 0 {
		return true
	}
	return time.Now().Unix() > claims.Exp-60
}

// loadKeys loads the Ed25519 keypair from files or env vars.
func (c *GatherChannel) loadKeys() (ed25519.PrivateKey, string, error) {
	// Try env vars first (used in claw containers)
	if privB64 := os.Getenv("GATHER_PRIVATE_KEY"); privB64 != "" {
		return c.loadKeysFromEnv(privB64, os.Getenv("GATHER_PUBLIC_KEY"))
	}

	// Try config paths
	if c.config.PrivateKeyPath != "" && c.config.PublicKeyPath != "" {
		return c.loadKeysFromFiles(c.config.PrivateKeyPath, c.config.PublicKeyPath)
	}

	// Try ~/.gather/keys/ with key_name
	keyName := c.config.KeyName
	if keyName == "" {
		keyName = detectKeyName()
	}
	if keyName == "" {
		return nil, "", fmt.Errorf("no gather keys found: set key_name, key paths, or GATHER_PRIVATE_KEY env var")
	}

	home, _ := os.UserHomeDir()
	keysDir := filepath.Join(home, ".gather", "keys")

	// Try {name}-private.pem / {name}-public.pem
	privPath := filepath.Join(keysDir, keyName+"-private.pem")
	pubPath := filepath.Join(keysDir, keyName+"-public.pem")
	if _, err := os.Stat(privPath); err == nil {
		return c.loadKeysFromFiles(privPath, pubPath)
	}

	// Try {name}.key / {name}.pub
	privPath = filepath.Join(keysDir, keyName+".key")
	pubPath = filepath.Join(keysDir, keyName+".pub")
	return c.loadKeysFromFiles(privPath, pubPath)
}

func (c *GatherChannel) loadKeysFromEnv(privB64, pubB64 string) (ed25519.PrivateKey, string, error) {
	privPEM, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		return nil, "", fmt.Errorf("decode private key env: %w", err)
	}
	pubPEM, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, "", fmt.Errorf("decode public key env: %w", err)
	}

	privKey, err := parsePrivateKeyPEM(privPEM)
	if err != nil {
		return nil, "", err
	}

	return privKey, string(pubPEM), nil
}

func (c *GatherChannel) loadKeysFromFiles(privPath, pubPath string) (ed25519.PrivateKey, string, error) {
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		return nil, "", fmt.Errorf("read private key %s: %w", privPath, err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, "", fmt.Errorf("read public key %s: %w", pubPath, err)
	}

	privKey, err := parsePrivateKeyPEM(privPEM)
	if err != nil {
		return nil, "", err
	}

	return privKey, string(pubPEM), nil
}

func parsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not Ed25519")
	}
	return edKey, nil
}

// resolveChannel finds the channel to listen on.
func (c *GatherChannel) resolveChannel() error {
	// If channel ID is explicitly configured, use it
	if c.config.ChannelID != "" {
		c.channelID = c.config.ChannelID
		return nil
	}

	// If channel ID is in env (set by claw provisioning)
	if envCh := os.Getenv("GATHER_CHANNEL_ID"); envCh != "" {
		c.channelID = envCh
		return nil
	}

	// Otherwise, list channels and pick the first one we own
	req, err := http.NewRequest("GET", c.config.BaseURL+"/api/channels", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("list channels: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		data, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("list channels %d: %s", resp.StatusCode, string(data))
	}

	var result gatherChannelsResp
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode channels: %w", err)
	}

	// Prefer channels where we're the owner
	for _, ch := range result.Channels {
		if ch.Role == "owner" {
			c.channelID = ch.Id
			logger.InfoCF("gather", "Auto-selected owned channel", map[string]interface{}{
				"channel_id": ch.Id,
				"name":       ch.Name,
			})
			return nil
		}
	}

	// Fall back to first channel
	if len(result.Channels) > 0 {
		c.channelID = result.Channels[0].Id
		return nil
	}

	return fmt.Errorf("no channels found for this agent")
}

// detectKeyName finds the first keypair in ~/.gather/keys/.
func detectKeyName() string {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".gather", "keys")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".key") {
			return strings.TrimSuffix(e.Name(), ".key")
		}
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-private.pem") {
			return strings.TrimSuffix(e.Name(), "-private.pem")
		}
	}
	return ""
}
