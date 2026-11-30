// Package conf reads mxpyrd-server.conf, an INI file with [server], [id] and
// [relay] sections. Every key is optional; command line flags override it.
package conf

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Role is what one mxpyrd-server process does.
type Role string

const (
	RoleAll   Role = "all"   // ID + signalling + relay in one process (the classic mxpyrd-relay)
	RoleID    Role = "id"    // ID + signalling; sessions are relayed on [relay] nodes
	RoleRelay Role = "relay" // relay node only
)

// Config is the whole server configuration.
type Config struct {
	// [server]
	Listen  string
	STUN    string // "" = same port as Listen, "off" = disabled
	TLSCert string
	TLSKey  string
	Role    Role
	Quiet   bool
	LogFile string
	// Access key (v1.1): clients must prove they know it.
	AccessKey        string
	AllowNoAccessKey bool

	// [id]
	DataFile    string
	AllowLegacy bool

	// [relay]
	Secret        string
	MaxSessions   int
	PairTimeout   time.Duration
	Nodes         []string
	Self          string // "auto", "true", "false"
	CheckInterval time.Duration
	InsecureTLS   bool
}

// Default is the configuration without a file: exactly the old mxpyrd-relay.
func Default() Config {
	return Config{
		Listen:        ":9528",
		Role:          RoleAll,
		DataFile:      "mxpyrd-ids.json",
		AllowLegacy:   true,
		PairTimeout:   20 * time.Second,
		Self:          "auto",
		CheckInterval: 5 * time.Second,
	}
}

// Load reads path over the defaults. A missing file is an error only when
// the caller asked for it explicitly (must).
func Load(path string, must bool) (Config, error) {
	c := Default()
	if path == "" {
		return c, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) && !must {
			return c, nil
		}
		return c, err
	}
	defer f.Close()
	section := ""
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		if t[0] == '[' && strings.HasSuffix(t, "]") {
			section = strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return c, fmt.Errorf("%s 第 %d 行：缺少 =", path, line)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = stripComment(strings.TrimSpace(v))
		if err := c.set(section, k, v); err != nil {
			return c, fmt.Errorf("%s 第 %d 行 [%s] %s：%v", path, line, section, k, err)
		}
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// stripComment removes a trailing " ; comment" or " # comment".
func stripComment(v string) string {
	for _, sep := range []string{" ;", "\t;", " #", "\t#"} {
		if i := strings.Index(v, sep); i >= 0 {
			v = v[:i]
		}
	}
	return strings.TrimSpace(v)
}

func (c *Config) set(section, k, v string) error {
	b := func() (bool, error) {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true, nil
		case "0", "false", "no", "off", "":
			return false, nil
		}
		return false, fmt.Errorf("应为 true 或 false：%q", v)
	}
	dur := func() (time.Duration, error) {
		if n, err := strconv.Atoi(v); err == nil {
			return time.Duration(n) * time.Second, nil
		}
		return time.ParseDuration(v)
	}
	var err error
	switch section + "." + k {
	case "server.listen":
		c.Listen = v
	case "server.stun":
		c.STUN = v
	case "server.tls_cert":
		c.TLSCert = v
	case "server.tls_key":
		c.TLSKey = v
	case "server.role":
		c.Role = Role(strings.ToLower(v))
	case "server.quiet":
		c.Quiet, err = b()
	case "server.log_file":
		c.LogFile = v
	case "server.access_key":
		c.AccessKey = v
	case "server.allow_no_key":
		c.AllowNoAccessKey, err = b()
	case "id.data_file":
		c.DataFile = v
	case "id.allow_legacy":
		c.AllowLegacy, err = b()
	case "relay.secret":
		c.Secret = v
	case "relay.max_sessions":
		c.MaxSessions, err = strconv.Atoi(v)
	case "relay.pair_timeout":
		c.PairTimeout, err = dur()
	case "relay.nodes":
		c.Nodes = SplitList(v)
	case "relay.self":
		c.Self = strings.ToLower(v)
	case "relay.check_interval":
		c.CheckInterval, err = dur()
	case "relay.insecure_tls":
		c.InsecureTLS, err = b()
	default:
		return fmt.Errorf("未知的配置项")
	}
	return err
}

// SplitList splits "a, b; c" into its items.
func SplitList(v string) []string {
	var out []string
	for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' }) {
		out = append(out, s)
	}
	return out
}

// RelayHere reports whether this process relays sessions itself.
func (c Config) RelayHere() bool {
	switch c.Role {
	case RoleRelay:
		return true
	case RoleID:
		return c.Self == "true"
	}
	switch c.Self {
	case "true":
		return true
	case "false":
		return false
	}
	return len(c.Nodes) == 0 // auto
}

// Validate checks values that would only fail later.
func (c Config) Validate() error {
	switch c.Role {
	case RoleAll, RoleID, RoleRelay:
	default:
		return fmt.Errorf("role 只能是 all / id / relay，当前为 %q", c.Role)
	}
	switch c.Self {
	case "auto", "true", "false":
	default:
		return fmt.Errorf("[relay] self 只能是 auto / true / false，当前为 %q", c.Self)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("tls_cert 和 tls_key 要同时设置")
	}
	if c.AccessKey != "" && len(c.AccessKey) < 16 {
		return fmt.Errorf("[server] access_key 至少 16 个字符（可用 mxpyrd-server -gen-secret 生成）")
	}
	if c.Role == RoleRelay && len(c.Secret) < 16 {
		return fmt.Errorf("中继节点（role = relay）必须设置至少 16 个字符的 [relay] secret，且与 ID 服务器相同")
	}
	if len(c.Nodes) > 0 && len(c.Secret) < 16 {
		return fmt.Errorf("配置了 [relay] nodes 时必须设置至少 16 个字符的 [relay] secret，且与各中继节点相同")
	}
	if c.Role == RoleID && len(c.Nodes) == 0 && c.Self != "true" {
		return fmt.Errorf("role = id 时需要在 [relay] nodes 填中继节点，或设置 self = true")
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("max_sessions 不能为负数")
	}
	if c.CheckInterval < time.Second {
		return fmt.Errorf("check_interval 不能小于 1 秒")
	}
	if c.DataFile == "" && c.Role != RoleRelay {
		return fmt.Errorf("[id] data_file 不能为空")
	}
	return nil
}
