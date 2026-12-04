package config

import (
	"encoding/json"
	"fmt"
	"os"
)

type Config struct {
	Server    string   `json:"server"`
	ServerIP  string   `json:"server_ip"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Mode      string   `json:"mode"` // "proxy" or "tun"
	Listen    string   `json:"listen"`
	SocksUser string   `json:"socks_user"`
	SocksPass string   `json:"socks_pass"`
	DNS       []string `json:"dns"`
	Interface string   `json:"interface"` // "auto", "wlan0", etc.
	Fwmark    string   `json:"fwmark"`
	MRU       int      `json:"mru"`
}

func Default() Config {
	return Config{
		Mode:      "proxy",
		Listen:    "127.0.0.1:10870",
		DNS:       []string{"1.1.1.1", "8.8.8.8"},
		Interface: "auto",
		Fwmark:    "auto",
		MRU:       1400,
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := Default()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Server == "" && cfg.ServerIP == "" {
		return nil, fmt.Errorf("config: server or server_ip must be set")
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("config: username and password must be set")
	}
	if cfg.Mode != "tun" {
		cfg.Mode = "proxy"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10870"
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []string{"1.1.1.1", "8.8.8.8"}
	}
	if cfg.Interface == "" {
		cfg.Interface = "auto"
	}
	if cfg.Fwmark == "" {
		cfg.Fwmark = "auto"
	}
	if cfg.MRU < 576 || cfg.MRU > 1500 {
		cfg.MRU = 1400
	}
	return &cfg, nil
}
