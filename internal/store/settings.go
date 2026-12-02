package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Settings struct {
	Observe                bool
	SiteName               string
	AdmitOnFingerprint     bool
	AdmitBelow             int
	DenyAt                 int
	Difficulty             int
	TokenTTL               time.Duration
	Clearance              time.Duration
	BindV4, BindV6         int
	SignalFailAt           int
	MinSolveMillis         int
	MaxFailures            int
	Penalty                time.Duration
	PromoteAfter           int
	RateRPS                float64
	RateBurst              int
	EventRetention         time.Duration
	LogAdmits              bool
	RobotsTxt              string
	FeedsEnabled           bool
	TrustKnownBrowsers     bool
	TrapsEnabled           bool
	TrapBan                time.Duration
	PersistBans            bool
	BotCacheSize           int
	BadStatus              map[int]bool
	ProbeMax               int
	ProbeLeak              time.Duration
	BehaviorBan            time.Duration
	TCPFingerprinting      bool
	UARotationWindow       time.Duration
	UARotationMax          int
	UnverifiedBotRPM       int
	MaxConnsPerClient      int
	ChallengeBitsPer       int
	ChallengeExtraBitsMax  int
	ClearanceBorderlineMin int
	HoneypotPath           string
	BeaconMissMax          int
	PageViewsPerMin        int
	MobileBanMinutes       int
	BanEscalation          int
	BanMax                 time.Duration
	StrikeMemory           time.Duration
	DenyContact            string
	AlertWebhook           string
	AlertFailMin           int
	AlertBanMin            int
	ContinueMaxScore       int
	GPUMinSources          int
	VersionMinPasses       int
	VersionTolerance       int
}

func parseSettings(kv map[string]string) (Settings, error) {
	var errs []string
	str := func(k string) string {
		v, ok := kv[k]
		if !ok {
			errs = append(errs, "missing setting "+k)
		}
		return v
	}
	num := func(k string) int {
		v := str(k)
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil && v != "" {
			errs = append(errs, fmt.Sprintf("setting %s: %q is not an integer", k, v))
		}
		return n
	}
	flt := func(k string) float64 {
		v := str(k)
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil && v != "" {
			errs = append(errs, fmt.Sprintf("setting %s: %q is not a number", k, v))
		}
		return n
	}
	flag := func(k string) bool { return num(k) != 0 }

	mode := str("mode")
	if mode != "observe" && mode != "enforce" {
		errs = append(errs, `setting mode must be "observe" or "enforce"`)
	}
	st := Settings{
		Observe:                mode == "observe",
		SiteName:               str("site_name"),
		AdmitOnFingerprint:     flag("admit_on_fingerprint"),
		AdmitBelow:             num("admit_below"),
		DenyAt:                 num("deny_at"),
		Difficulty:             num("challenge_difficulty"),
		TokenTTL:               time.Duration(num("token_ttl_seconds")) * time.Second,
		Clearance:              time.Duration(num("clearance_hours")) * time.Hour,
		BindV4:                 num("bind_v4_bits"),
		BindV6:                 num("bind_v6_bits"),
		SignalFailAt:           num("signal_fail_at"),
		MinSolveMillis:         num("min_solve_ms"),
		MaxFailures:            num("max_failures"),
		Penalty:                time.Duration(num("penalty_minutes")) * time.Minute,
		PromoteAfter:           num("learn_promote_after"),
		RateRPS:                flt("rate_rps"),
		RateBurst:              num("rate_burst"),
		EventRetention:         time.Duration(num("event_retention_days")) * 24 * time.Hour,
		LogAdmits:              flag("log_admits"),
		RobotsTxt:              str("robots_txt"),
		FeedsEnabled:           flag("feeds_enabled"),
		TrustKnownBrowsers:     flag("trust_known_browsers"),
		TrapsEnabled:           flag("traps_enabled"),
		TrapBan:                time.Duration(num("trap_ban_hours")) * time.Hour,
		PersistBans:            flag("persist_bans"),
		BotCacheSize:           num("bot_cache_size"),
		BadStatus:              map[int]bool{},
		ProbeMax:               num("probe_max"),
		ProbeLeak:              time.Duration(num("probe_leak_seconds")) * time.Second,
		BehaviorBan:            time.Duration(num("behavior_ban_minutes")) * time.Minute,
		TCPFingerprinting:      flag("tcp_fingerprinting"),
		UARotationWindow:       time.Duration(num("ua_rotation_window_seconds")) * time.Second,
		UARotationMax:          num("ua_rotation_max"),
		UnverifiedBotRPM:       num("unverified_bot_rpm"),
		MaxConnsPerClient:      num("max_conns_per_client"),
		ChallengeBitsPer:       num("challenge_bits_per"),
		ChallengeExtraBitsMax:  num("challenge_extra_bits_max"),
		ClearanceBorderlineMin: num("clearance_borderline_minutes"),
		HoneypotPath:           str("honeypot_path"),
		BeaconMissMax:          num("beacon_miss_max"),
		PageViewsPerMin:        num("pageviews_per_minute_max"),
		MobileBanMinutes:       num("mobile_ban_minutes"),
		BanEscalation:          num("ban_escalation"),
		BanMax:                 time.Duration(num("ban_max_hours")) * time.Hour,
		StrikeMemory:           time.Duration(num("strike_memory_days")) * 24 * time.Hour,
		DenyContact:            str("deny_contact"),
		AlertWebhook:           str("alert_webhook"),
		AlertFailMin:           num("alert_fail_min"),
		AlertBanMin:            num("alert_ban_min"),
		ContinueMaxScore:       num("continue_max_score"),
		GPUMinSources:          num("gpu_min_sources"),
		VersionMinPasses:       num("version_check_min_passes"),
		VersionTolerance:       num("version_check_tolerance"),
	}
	for _, c := range strings.Split(str("bad_status_codes"), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(c)); err == nil {
			st.BadStatus[n] = true
		}
	}
	if st.Difficulty < 0 || st.Difficulty > 32 {
		errs = append(errs, "challenge_difficulty must be 0..32")
	}
	if st.BindV4 < 0 || st.BindV4 > 32 || st.BindV6 < 0 || st.BindV6 > 128 {
		errs = append(errs, "bind_v4_bits/bind_v6_bits out of range")
	}
	if st.TokenTTL <= 0 || st.Clearance <= 0 {
		errs = append(errs, "token_ttl_seconds and clearance_hours must be > 0")
	}
	if w := st.AlertWebhook; w != "" && !strings.HasPrefix(w, "https://") && !strings.HasPrefix(w, "http://") {
		errs = append(errs, "alert_webhook must be an http(s) URL")
	}
	if len(errs) > 0 {
		return st, errors.New(strings.Join(errs, "; "))
	}
	return st, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE settings SET value = ? WHERE key = ?", value, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown setting %q", key)
	}
	kv := map[string]string{}
	rs, err := tx.QueryContext(ctx, "SELECT key, value FROM settings")
	if err != nil {
		return err
	}
	for rs.Next() {
		var k, v string
		if err := rs.Scan(&k, &v); err != nil {
			rs.Close()
			return err
		}
		kv[k] = v
	}
	rs.Close()
	if _, err := parseSettings(kv); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = s.Reload(ctx)
	return err
}
