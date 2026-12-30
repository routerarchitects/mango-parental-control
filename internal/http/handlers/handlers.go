package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"gopkg.in/yaml.v3"

	"github.com/routerarchitects/mango-parental-control/internal/db"
	"github.com/routerarchitects/mango-parental-control/internal/models"
)

var macRegex = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
var timeRegex = regexp.MustCompile(`^(0[0-9]|1[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)
var dateRegex = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
var isoDateTimeRegex = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T(0[0-9]|1[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)

const maxClientAccessDuration = 30 * 24 * time.Hour

func parseCanonicalISOUTC(s string) (time.Time, error) {
	if !isoDateTimeRegex.MatchString(s) {
		return time.Time{}, fmt.Errorf("Invalid date format")
	}
	return time.Parse("2006-01-02T15:04:05", s)
}

func validateUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}

func validateMAC(s string) bool {
	return macRegex.MatchString(s)
}

func normalizeMAC(s string) string {
	return strings.ToUpper(s)
}

func isClientAccessExpired(now time.Time, startDateStr, stopTimeStr string) bool {
	if strings.Contains(startDateStr, "T") || strings.Contains(stopTimeStr, "T") {
		target := stopTimeStr
		if !strings.Contains(target, "T") {
			target = startDateStr
		}
		if t, err := parseCanonicalISOUTC(target); err == nil {
			return !now.Before(t)
		}
	}
	localDateStr := now.Format("2006-01-02")
	if localDateStr > startDateStr {
		return true
	}
	if localDateStr == startDateStr {
		localTimeStr := now.Format("15:04:05")
		if localTimeStr >= stopTimeStr {
			return true
		}
	}
	return false
}

func sendError(c fiber.Ctx, status int, code, message string, details map[string]any) error {
	return c.Status(status).JSON(models.ErrorResponse{
		Error: models.ErrorDetail{
			Code:    code,
			Message: message,
			Details: details,
		},
	})
}

func validateExtraFields(body []byte, allowed []string) error {
	var rawBody map[string]any
	if err := json.Unmarshal(body, &rawBody); err != nil {
		return err
	}
	allowedMap := make(map[string]bool, len(allowed))
	for _, val := range allowed {
		allowedMap[val] = true
	}
	for k := range rawBody {
		if !allowedMap[k] {
			return fmt.Errorf("Unknown extra field: %s", k)
		}
	}
	return nil
}

func validateScheduleRequest(req models.ScheduleRequest, isUpdate bool) (string, error) {
	if req.Name == "" || req.ActionType == "" || req.TargetKind == "" || req.StartMinute == nil || req.StopMinute == nil || len(req.Weekdays) == 0 || (isUpdate && req.Enabled == nil) {
		return "invalid_request", fmt.Errorf("Missing required fields")
	}
	if req.ActionType != "BLOCK" {
		return "invalid_request", fmt.Errorf("action_type must be BLOCK")
	}
	if req.TargetKind != "INTERNET" && req.TargetKind != "APP" {
		return "invalid_request", fmt.Errorf("target_kind must be INTERNET or APP")
	}
	if *req.StartMinute < 0 || *req.StartMinute > 1439 || *req.StopMinute < 0 || *req.StopMinute > 1439 {
		return "invalid_request", fmt.Errorf("Minutes must be between 0 and 1439")
	}
	if *req.StartMinute == *req.StopMinute {
		return "invalid_schedule", fmt.Errorf("Start and stop minutes must not be equal")
	}
	wMap := make(map[int]bool)
	for _, w := range req.Weekdays {
		if w < 0 || w > 6 {
			return "invalid_request", fmt.Errorf("Weekdays must be in range 0..6")
		}
		if wMap[w] {
			return "invalid_request", fmt.Errorf("Duplicate weekdays are rejected")
		}
		wMap[w] = true
	}
	if req.TargetKind == "INTERNET" && req.TargetValue != nil {
		return "invalid_request", fmt.Errorf("target_value must be null for INTERNET")
	}
	if req.TargetKind == "APP" {
		if req.TargetValue == nil || *req.TargetValue == "" {
			return "invalid_request", fmt.Errorf("target_value is required for APP")
		}
		if strings.ToUpper(*req.TargetValue) != "YOUTUBE" {
			return "invalid_request", fmt.Errorf("Only YOUTUBE (case-insensitive) is supported for APP schedules")
		}
	}
	return "", nil
}

func getMaxGroupsLimit() int {
	val := os.Getenv("PC_MAX_GROUPS_LIMIT")
	if val == "" {
		return 20
	}
	var limit int
	if _, err := fmt.Sscan(val, &limit); err != nil {
		return 20
	}
	return limit
}

func getMaxSchedulesLimit() int {
	val := os.Getenv("PC_MAX_SCHEDULES_LIMIT")
	if val == "" {
		return 20
	}
	var limit int
	if _, err := fmt.Sscan(val, &limit); err != nil {
		return 20
	}
	return limit
}

type FirewallDefaults struct {
	Src    string `yaml:"src"`
	Dest   string `yaml:"dest"`
	Family string `yaml:"family"`
	Proto  string `yaml:"proto"`
	Target string `yaml:"target"`
}

type DefaultsConfig struct {
	FirewallDefaults FirewallDefaults `yaml:"firewall_defaults"`
}

func loadFirewallDefaults() FirewallDefaults {
	fd := FirewallDefaults{
		Src:    "down1v0",
		Dest:   "up0v0",
		Family: "any",
		Proto:  "all",
		Target: "REJECT",
	}

	defaultsFile := os.Getenv("PC_RENDER_DEFAULTS_FILE")
	if defaultsFile == "" {
		defaultsFile = "configs/defaults/config-raw-defaults.yaml"
	}
	if data, err := os.ReadFile(defaultsFile); err == nil {
		var cfg DefaultsConfig
		if err := yaml.Unmarshal(data, &cfg); err == nil {
			if cfg.FirewallDefaults.Src != "" {
				fd.Src = cfg.FirewallDefaults.Src
			}
			if cfg.FirewallDefaults.Dest != "" {
				fd.Dest = cfg.FirewallDefaults.Dest
			}
			if cfg.FirewallDefaults.Family != "" {
				fd.Family = cfg.FirewallDefaults.Family
			}
			if cfg.FirewallDefaults.Proto != "" {
				fd.Proto = cfg.FirewallDefaults.Proto
			}
			if cfg.FirewallDefaults.Target != "" {
				fd.Target = cfg.FirewallDefaults.Target
			}
		}
	}

	if val := os.Getenv("PC_FIREWALL_DEFAULT_SRC"); val != "" {
		fd.Src = val
	}
	if val := os.Getenv("PC_FIREWALL_DEFAULT_DEST"); val != "" {
		fd.Dest = val
	}
	if val := os.Getenv("PC_FIREWALL_DEFAULT_FAMILY"); val != "" {
		fd.Family = val
	}
	if val := os.Getenv("PC_FIREWALL_DEFAULT_PROTO"); val != "" {
		fd.Proto = val
	}
	if val := os.Getenv("PC_FIREWALL_DEFAULT_TARGET"); val != "" {
		fd.Target = val
	}

	return fd
}

func formatMinute(m int) string {
	return fmt.Sprintf("%02d:%02d:00", m/60, m%60)
}

func renderWeekdays(weekdays []int) string {
	names := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	sort.Ints(weekdays)
	var parts []string
	for _, w := range weekdays {
		if w >= 0 && w <= 6 {
			parts = append(parts, names[w])
		}
	}
	return "'" + strings.Join(parts, " ") + "'"
}

func renderConfigRaw(ctx context.Context, dbConn *db.Database, subscriberID string) ([]models.ConfigRawCommand, error) {
	type dbGroup struct {
		ID          string
		ConfigIndex int
		Name        string
		Description *string
	}
	rows, err := dbConn.Pool.Query(ctx, "SELECT id, config_index, name, description FROM pc_groups WHERE subscriber_id = $1 ORDER BY config_index ASC", subscriberID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []dbGroup
	for rows.Next() {
		var g dbGroup
		if err := rows.Scan(&g.ID, &g.ConfigIndex, &g.Name, &g.Description); err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	type dbDevice struct {
		GroupID   string
		ClientMAC string
	}
	dRows, err := dbConn.Pool.Query(ctx, "SELECT group_id, client_mac FROM pc_group_devices WHERE subscriber_id = $1", subscriberID)
	if err != nil {
		return nil, err
	}
	defer dRows.Close()

	groupDevices := make(map[string][]string)
	for dRows.Next() {
		var d dbDevice
		if err := dRows.Scan(&d.GroupID, &d.ClientMAC); err != nil {
			return nil, err
		}
		normalizedMAC := normalizeMAC(d.ClientMAC)
		groupDevices[d.GroupID] = append(groupDevices[d.GroupID], normalizedMAC)
	}
	if err := dRows.Err(); err != nil {
		return nil, err
	}

	type dbSchedule struct {
		ID          string
		ConfigIndex int
		Name        string
		Description *string
		Enabled     bool
		ActionType  string
		TargetKind  string
		TargetValue *string
		StartMinute int
		StopMinute  int
		Weekdays    []int
	}
	sRows, err := dbConn.Pool.Query(ctx, "SELECT id, config_index, name, description, enabled, action_type, target_kind, target_value, start_minute, stop_minute, weekdays FROM pc_schedules WHERE subscriber_id = $1 ORDER BY config_index ASC", subscriberID)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()

	var schedules []dbSchedule
	for sRows.Next() {
		var s dbSchedule
		var pgWeekdays []int16
		if err := sRows.Scan(&s.ID, &s.ConfigIndex, &s.Name, &s.Description, &s.Enabled, &s.ActionType, &s.TargetKind, &s.TargetValue, &s.StartMinute, &s.StopMinute, &pgWeekdays); err != nil {
			return nil, err
		}
		s.Weekdays = make([]int, len(pgWeekdays))
		for i, w := range pgWeekdays {
			s.Weekdays[i] = int(w)
		}
		schedules = append(schedules, s)
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	type dbLink struct {
		GroupID    string
		ScheduleID string
	}
	lRows, err := dbConn.Pool.Query(ctx, "SELECT group_id, schedule_id FROM pc_group_schedules WHERE subscriber_id = $1", subscriberID)
	if err != nil {
		return nil, err
	}
	defer lRows.Close()

	groupLinks := make(map[string][]string)
	for lRows.Next() {
		var l dbLink
		if err := lRows.Scan(&l.GroupID, &l.ScheduleID); err != nil {
			return nil, err
		}
		groupLinks[l.GroupID] = append(groupLinks[l.GroupID], l.ScheduleID)
	}
	if err := lRows.Err(); err != nil {
		return nil, err
	}

	defaults := loadFirewallDefaults()
	var hasYouTubeBlock bool
	var rulesCommands []models.ConfigRawCommand

	for _, g := range groups {
		macs, hasDevices := groupDevices[g.ID]
		if !hasDevices || len(macs) == 0 {
			continue
		}
		sort.Strings(macs)

		linkedSchIDs := groupLinks[g.ID]
		if len(linkedSchIDs) == 0 {
			continue
		}

		var activeSchedules []dbSchedule
		for _, sID := range linkedSchIDs {
			for _, s := range schedules {
				if s.ID == sID && s.Enabled {
					activeSchedules = append(activeSchedules, s)
				}
			}
		}

		if len(activeSchedules) == 0 {
			continue
		}

		sort.Slice(activeSchedules, func(i, j int) bool {
			return activeSchedules[i].ConfigIndex < activeSchedules[j].ConfigIndex
		})

		for _, s := range activeSchedules {
			gIndexStr := fmt.Sprintf("%03d", g.ConfigIndex)
			sIndexStr := fmt.Sprintf("%03d", s.ConfigIndex)

			if s.TargetKind == "INTERNET" {
				secName := fmt.Sprintf("firewall.pc_rule_g%s_s%s_internet", gIndexStr, sIndexStr)
				dispName := fmt.Sprintf("PC_Block_g%s_s%s_Internet", gIndexStr, sIndexStr)

				rulesCommands = append(rulesCommands,
					models.ConfigRawCommand{"set", secName, "rule"},
					models.ConfigRawCommand{"set", secName + ".name", dispName},
					models.ConfigRawCommand{"set", secName + ".enabled", "1"},
					models.ConfigRawCommand{"set", secName + ".dest", defaults.Dest},
					models.ConfigRawCommand{"set", secName + ".family", defaults.Family},
					models.ConfigRawCommand{"set", secName + ".proto", defaults.Proto},
					models.ConfigRawCommand{"set", secName + ".src", defaults.Src},
					models.ConfigRawCommand{"set", secName + ".target", defaults.Target},
					models.ConfigRawCommand{"set", secName + ".start_time", formatMinute(s.StartMinute)},
					models.ConfigRawCommand{"set", secName + ".stop_time", formatMinute(s.StopMinute)},
					models.ConfigRawCommand{"set", secName + ".weekdays", renderWeekdays(s.Weekdays)},
				)
				for _, mac := range macs {
					rulesCommands = append(rulesCommands, models.ConfigRawCommand{"add_list", secName + ".src_mac", mac})
				}
			} else if s.TargetKind == "APP" && s.TargetValue != nil && strings.ToUpper(*s.TargetValue) == "YOUTUBE" {
				hasYouTubeBlock = true
				secName := fmt.Sprintf("firewall.pc_rule_g%s_s%s_youtube", gIndexStr, sIndexStr)
				dispName := fmt.Sprintf("PC_Block_g%s_s%s_YouTube", gIndexStr, sIndexStr)

				rulesCommands = append(rulesCommands,
					models.ConfigRawCommand{"set", secName, "rule"},
					models.ConfigRawCommand{"set", secName + ".name", dispName},
					models.ConfigRawCommand{"set", secName + ".enabled", "1"},
					models.ConfigRawCommand{"set", secName + ".dest", defaults.Dest},
					models.ConfigRawCommand{"set", secName + ".family", defaults.Family},
					models.ConfigRawCommand{"set", secName + ".ipset", "yt_domains"},
					models.ConfigRawCommand{"set", secName + ".proto", defaults.Proto},
					models.ConfigRawCommand{"set", secName + ".src", defaults.Src},
					models.ConfigRawCommand{"set", secName + ".target", defaults.Target},
					models.ConfigRawCommand{"set", secName + ".start_time", formatMinute(s.StartMinute)},
					models.ConfigRawCommand{"set", secName + ".stop_time", formatMinute(s.StopMinute)},
					models.ConfigRawCommand{"set", secName + ".weekdays", renderWeekdays(s.Weekdays)},
				)
				for _, mac := range macs {
					rulesCommands = append(rulesCommands, models.ConfigRawCommand{"add_list", secName + ".src_mac", mac})
				}
			}
		}
	}

	var finalCommands []models.ConfigRawCommand
	if hasYouTubeBlock {
		finalCommands = append(finalCommands,
			models.ConfigRawCommand{"set", "dhcp.pc_app_youtube_domains", "ipset"},
			models.ConfigRawCommand{"add_list", "dhcp.pc_app_youtube_domains.name", "yt_domains"},
			models.ConfigRawCommand{"add_list", "dhcp.pc_app_youtube_domains.domain", "youtube.com"},
			models.ConfigRawCommand{"add_list", "dhcp.pc_app_youtube_domains.domain", "www.youtube.com"},
			models.ConfigRawCommand{"add_list", "dhcp.pc_app_youtube_domains.domain", "m.youtube.com"},
			models.ConfigRawCommand{"add_list", "dhcp.pc_app_youtube_domains.domain", "youtu.be"},
			models.ConfigRawCommand{"set", "firewall.pc_app_youtube_ipset", "ipset"},
			models.ConfigRawCommand{"set", "firewall.pc_app_youtube_ipset.name", "yt_domains"},
			models.ConfigRawCommand{"set", "firewall.pc_app_youtube_ipset.comment", "block youtube domains"},
			models.ConfigRawCommand{"set", "firewall.pc_app_youtube_ipset.family", "ipv4"},
			models.ConfigRawCommand{"set", "firewall.pc_app_youtube_ipset.counters", "1"},
			models.ConfigRawCommand{"add_list", "firewall.pc_app_youtube_ipset.match", "dest_ip"},
		)
	}

	type dbClientAccess struct {
		ClientMAC string
		StartDate *string
		StopDate  *string
		StartTime *string
		StopTime  *string
		ExpiresAt *time.Time
	}
	caRows, err := dbConn.Pool.Query(ctx, `
		SELECT client_mac, start_date::text, stop_date::text, start_time::text, stop_time::text, expires_at
		FROM pc_client_access
		WHERE subscriber_id = $1
	`, subscriberID)
	if err != nil {
		return nil, err
	}
	defer caRows.Close()

	nowTime := time.Now().UTC()
	var clientAccesses []dbClientAccess
	for caRows.Next() {
		var ca dbClientAccess
		if err := caRows.Scan(&ca.ClientMAC, &ca.StartDate, &ca.StopDate, &ca.StartTime, &ca.StopTime, &ca.ExpiresAt); err != nil {
			return nil, err
		}
		hasAllNull := ca.StartDate == nil && ca.StopDate == nil
		if hasAllNull {
			clientAccesses = append(clientAccesses, ca)
		} else if ca.StartDate != nil && ca.StopDate != nil {
			isExpired := false
			if ca.ExpiresAt != nil {
				isExpired = !nowTime.Before(*ca.ExpiresAt)
			} else if strings.Contains(*ca.StopDate, "T") {
				if t, err := parseCanonicalISOUTC(*ca.StopDate); err == nil {
					isExpired = !nowTime.Before(t)
				}
			} else if ca.StopTime != nil {
				isExpired = isClientAccessExpired(nowTime, *ca.StartDate, *ca.StopTime)
			}
			if !isExpired {
				clientAccesses = append(clientAccesses, ca)
			}
		}
	}
	if err := caRows.Err(); err != nil {
		return nil, err
	}

	for i := range clientAccesses {
		clientAccesses[i].ClientMAC = normalizeMAC(clientAccesses[i].ClientMAC)
	}
	sort.Slice(clientAccesses, func(i, j int) bool {
		return clientAccesses[i].ClientMAC < clientAccesses[j].ClientMAC
	})

	var clientAccessCommands []models.ConfigRawCommand
	for _, ca := range clientAccesses {
		macToken := strings.ReplaceAll(ca.ClientMAC, ":", "_")
		secName := "firewall.pc_client_access_" + macToken
		dispName := "PC_ClientAccess_" + macToken

		clientAccessCommands = append(clientAccessCommands,
			models.ConfigRawCommand{"set", secName, "rule"},
			models.ConfigRawCommand{"set", secName + ".name", dispName},
			models.ConfigRawCommand{"set", secName + ".enabled", "1"},
			models.ConfigRawCommand{"set", secName + ".src", defaults.Src},
			models.ConfigRawCommand{"set", secName + ".dest", defaults.Dest},
			models.ConfigRawCommand{"set", secName + ".family", defaults.Family},
			models.ConfigRawCommand{"set", secName + ".proto", defaults.Proto},
			models.ConfigRawCommand{"set", secName + ".target", defaults.Target},
		)
		if ca.StartDate != nil && ca.StopDate != nil {
			clientAccessCommands = append(clientAccessCommands,
				models.ConfigRawCommand{"set", secName + ".start_date", *ca.StartDate},
				models.ConfigRawCommand{"set", secName + ".stop_date", *ca.StopDate},
			)
			if ca.StartTime != nil && ca.StopTime != nil && !strings.Contains(*ca.StartDate, "T") {
				clientAccessCommands = append(clientAccessCommands,
					models.ConfigRawCommand{"set", secName + ".start_time", *ca.StartTime},
					models.ConfigRawCommand{"set", secName + ".stop_time", *ca.StopTime},
				)
			}
		}
		clientAccessCommands = append(clientAccessCommands, models.ConfigRawCommand{"add_list", secName + ".src_mac", ca.ClientMAC})
	}

	finalCommands = append(finalCommands, rulesCommands...)
	finalCommands = append(finalCommands, clientAccessCommands...)
	return finalCommands, nil
}

func reconcilePolicyHash(ctx context.Context, dbConn *db.Database, subscriberID string, commands []models.ConfigRawCommand) (bool, error) {
	var newHash string
	if len(commands) > 0 {
		hBytes, _ := json.Marshal(commands)
		hasher := sha256.New()
		hasher.Write(hBytes)
		newHash = hex.EncodeToString(hasher.Sum(nil))
	} else {
		newHash = ""
	}

	// Atomically ensure the subscriber row exists without raising 23505 under concurrent writes.
	tag, err := dbConn.Pool.Exec(ctx, `
		INSERT INTO pc_policy_state (subscriber_id, policy_hash, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (subscriber_id) DO NOTHING
	`, subscriberID, newHash)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return len(commands) > 0, nil
	}

	tag, err = dbConn.Pool.Exec(ctx, `
		UPDATE pc_policy_state
		SET policy_hash = $2, updated_at = NOW()
		WHERE subscriber_id = $1 AND policy_hash IS DISTINCT FROM $2
	`, subscriberID, newHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func handleConfigRaw(ctx context.Context, dbConn *db.Database, subscriberID string) ([]models.ConfigRawCommand, bool, error) {
	commands, err := renderConfigRaw(ctx, dbConn, subscriberID)
	if err != nil {
		return nil, false, err
	}

	changed, err := reconcilePolicyHash(ctx, dbConn, subscriberID, commands)
	if err != nil {
		return nil, false, err
	}
	if !changed {
		return nil, false, nil
	}
	if len(commands) == 0 {
		return []models.ConfigRawCommand{}, true, nil
	}
	return commands, true, nil
}

type ServiceHandler struct {
	DB *db.Database
}

func NewServiceHandler(dbConn *db.Database) *ServiceHandler {
	return &ServiceHandler{DB: dbConn}
}

// Group Endpoints

func (h *ServiceHandler) ListGroups(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}

	rows, err := h.DB.Pool.Query(c.Context(), `
		-- Left join pc_group_devices to count assigned devices per group.
		-- Joining on both subscriber_id and group_id enforces subscriber boundary isolation.
		-- COUNT(d.client_mac) correctly returns 0 when no devices are assigned to a group.
		SELECT g.id, g.subscriber_id, g.config_index, g.name, g.description, g.created_at, g.updated_at,
		       COUNT(d.client_mac) AS device_count
		FROM pc_groups g
		LEFT JOIN pc_group_devices d ON d.subscriber_id = g.subscriber_id AND d.group_id = g.id
		WHERE g.subscriber_id = $1
		GROUP BY g.id, g.subscriber_id, g.config_index, g.name, g.description, g.created_at, g.updated_at
		ORDER BY g.config_index ASC
	`, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer rows.Close()

	var groups []models.GroupWithDeviceCount
	for rows.Next() {
		var g models.GroupWithDeviceCount
		if err := rows.Scan(&g.ID, &g.SubscriberID, &g.GroupConfigIndex, &g.Name, &g.Description,
			&g.CreatedAt, &g.UpdatedAt, &g.DeviceCount); err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if groups == nil {
		groups = []models.GroupWithDeviceCount{}
	}
	return c.JSON(groups)
}

func (h *ServiceHandler) CreateGroup(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}

	var req models.GroupCreateRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"name", "description"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if req.Name == "" {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Group name is required", nil)
	}

	// Check group limits
	var count int
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT COUNT(*) FROM pc_groups WHERE subscriber_id = $1", subID).Scan(&count)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if count >= getMaxGroupsLimit() {
		return sendError(c, fiber.StatusConflict, "invalid_group", "Group limit reached", nil)
	}

	// Check duplicate name
	var exists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND name = $2)", subID, req.Name).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if exists {
		return sendError(c, fiber.StatusConflict, "invalid_group", "Duplicate group name", nil)
	}

	// Insert group with retry on config_index unique violation
	var nextIndex int
	gID := uuid.New().String()
	now := time.Now().UTC()
	inserted := false

	for retry := 0; retry < 10; retry++ {
		err = h.DB.Pool.QueryRow(c.Context(), "SELECT COALESCE(MAX(config_index), 0) + 1 FROM pc_groups WHERE subscriber_id = $1", subID).Scan(&nextIndex)
		if err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}

		_, err = h.DB.Pool.Exec(c.Context(), `
			INSERT INTO pc_groups (id, subscriber_id, config_index, name, description, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, gID, subID, nextIndex, req.Name, req.Description, now, now)
		if err == nil {
			inserted = true
			break
		}

		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if !inserted {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", "Failed to allocate unique config index for group", nil)
	}

	// Call config-raw
	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupWriteResponse{
		Group: models.Group{
			ID:               gID,
			SubscriberID:     subID,
			GroupConfigIndex: nextIndex,
			Name:             req.Name,
			Description:      req.Description,
			CreatedAt:        now,
			UpdatedAt:        now,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) GetGroup(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var g models.Group
	err := h.DB.Pool.QueryRow(c.Context(), `
		SELECT id, subscriber_id, config_index, name, description, created_at, updated_at
		FROM pc_groups
		WHERE subscriber_id = $1 AND id = $2
	`, subID, gID).Scan(&g.ID, &g.SubscriberID, &g.GroupConfigIndex, &g.Name, &g.Description, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(g)
}

func (h *ServiceHandler) UpdateGroup(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.GroupPutRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"name", "description"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if req.Name == "" {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Group name is required", nil)
	}

	// Check if group exists
	var current models.Group
	err := h.DB.Pool.QueryRow(c.Context(), `
		SELECT id, subscriber_id, config_index, name, description, created_at, updated_at
		FROM pc_groups
		WHERE subscriber_id = $1 AND id = $2
	`, subID, gID).Scan(&current.ID, &current.SubscriberID, &current.GroupConfigIndex, &current.Name, &current.Description, &current.CreatedAt, &current.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	// Check duplicate name
	var exists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND name = $2 AND id <> $3)", subID, req.Name, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if exists {
		return sendError(c, fiber.StatusConflict, "invalid_group", "Duplicate group name", nil)
	}

	now := time.Now().UTC()
	_, err = h.DB.Pool.Exec(c.Context(), `
		UPDATE pc_groups
		SET name = $1, description = $2, updated_at = $3
		WHERE subscriber_id = $4 AND id = $5
	`, req.Name, req.Description, now, subID, gID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupWriteResponse{
		Group: models.Group{
			ID:               gID,
			SubscriberID:     subID,
			GroupConfigIndex: current.GroupConfigIndex,
			Name:             req.Name,
			Description:      req.Description,
			CreatedAt:        current.CreatedAt,
			UpdatedAt:        now,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) DeleteGroup(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	_, err = h.DB.Pool.Exec(c.Context(), "DELETE FROM pc_groups WHERE subscriber_id = $1 AND id = $2", subID, gID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ConfigRawResponse{
		ConfigRaw: cfgRaw,
	})
}

// Device Endpoints

func (h *ServiceHandler) ListDevices(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	rows, err := h.DB.Pool.Query(c.Context(), `
		SELECT subscriber_id, group_id, client_mac, created_at, updated_at
		FROM pc_group_devices
		WHERE subscriber_id = $1 AND group_id = $2
	`, subID, gID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer rows.Close()

	var devices []models.GroupDevice
	for rows.Next() {
		var d models.GroupDevice
		if err := rows.Scan(&d.SubscriberID, &d.GroupID, &d.ClientMAC, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if devices == nil {
		devices = []models.GroupDevice{}
	}
	return c.JSON(devices)
}

// maxBulkDevices is the maximum number of client MAC addresses allowed in a single bulk request (batch-size protection).
const maxBulkDevices = 100

var (
	errGroupNotFound         = errors.New("group_not_found")
	errDeviceAlreadyAssigned = errors.New("device_already_assigned")
)

type deviceAssignmentResult struct {
	devices   []models.GroupDevice
	configRaw []models.ConfigRawCommand
}

func (h *ServiceHandler) assignDevicesToGroup(ctx context.Context, subID, gID string, normalizedMACs []string) (*deviceAssignmentResult, error) {
	// Begin atomic transaction
	tx, err := h.DB.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// Check if group exists for this subscriber inside the transaction
	var exists bool
	err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errGroupNotFound
	}

	// Find existing assignments for all requested MACs
	type existingDevice struct {
		GroupID   string
		ClientMAC string
		CreatedAt time.Time
		UpdatedAt time.Time
	}
	existingMap := make(map[string]existingDevice)

	rows, err := tx.Query(ctx, `
		SELECT group_id, client_mac::text, created_at, updated_at
		FROM pc_group_devices
		WHERE subscriber_id = $1 AND client_mac = ANY($2::text[]::macaddr[])
	`, subID, normalizedMACs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var d existingDevice
		if err := rows.Scan(&d.GroupID, &d.ClientMAC, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		normMAC := normalizeMAC(d.ClientMAC)
		existingMap[normMAC] = d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Detect cross-group conflicts
	for _, norm := range normalizedMACs {
		if existing, ok := existingMap[norm]; ok {
			if existing.GroupID != gID {
				return nil, errDeviceAlreadyAssigned
			}
		}
	}

	now := time.Now().UTC()
	newCount := 0
	resultDevices := make([]models.GroupDevice, 0, len(normalizedMACs))

	for _, norm := range normalizedMACs {
		if existing, ok := existingMap[norm]; ok {
			// Idempotent assignment: already in target group
			resultDevices = append(resultDevices, models.GroupDevice{
				SubscriberID: subID,
				GroupID:      gID,
				ClientMAC:    norm,
				CreatedAt:    existing.CreatedAt,
				UpdatedAt:    existing.UpdatedAt,
			})
		} else {
			_, err := tx.Exec(ctx, `
				INSERT INTO pc_group_devices (subscriber_id, group_id, client_mac, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5)
			`, subID, gID, norm, now, now)
			if err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "pc_group_devices_pkey" {
					return nil, errDeviceAlreadyAssigned
				}
				return nil, err
			}
			newCount++
			resultDevices = append(resultDevices, models.GroupDevice{
				SubscriberID: subID,
				GroupID:      gID,
				ClientMAC:    norm,
				CreatedAt:    now,
				UpdatedAt:    now,
			})
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	var cfgRaw []models.ConfigRawCommand
	if newCount > 0 {
		var err error
		cfgRaw, _, err = handleConfigRaw(ctx, h.DB, subID)
		if err != nil {
			return nil, err
		}
	} else {
		// Idempotent assignment: no DB state changed, but return the effective
		// config-raw so the caller can reconcile a previous delivery failure.
		var err error
		cfgRaw, err = renderConfigRaw(ctx, h.DB, subID)
		if err != nil {
			return nil, err
		}
	}

	if resultDevices == nil {
		resultDevices = []models.GroupDevice{}
	}

	return &deviceAssignmentResult{
		devices:   resultDevices,
		configRaw: cfgRaw,
	}, nil
}

func (h *ServiceHandler) AddDevice(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.GroupDeviceCreateRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields (only client_mac is allowed)
	if err := validateExtraFields(c.Body(), []string{"client_mac"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if req.ClientMAC == "" {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "client_mac is required", nil)
	}
	if !validateMAC(req.ClientMAC) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid MAC address format", nil)
	}

	normalizedMAC := normalizeMAC(req.ClientMAC)

	res, err := h.assignDevicesToGroup(c.Context(), subID, gID, []string{normalizedMAC})
	if err != nil {
		if errors.Is(err, errGroupNotFound) {
			return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
		}
		if errors.Is(err, errDeviceAlreadyAssigned) {
			return sendError(c, fiber.StatusConflict, "device_already_assigned", "Device already assigned to another group", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupDeviceWriteResponse{
		GroupDevice: res.devices[0],
		ConfigRaw:   res.configRaw,
	})
}

func (h *ServiceHandler) AddDevicesV2(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.GroupDeviceBulkCreateRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields (only client_macs is allowed)
	if err := validateExtraFields(c.Body(), []string{"client_macs"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if len(req.ClientMACs) == 0 {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "client_macs is required and must contain at least one MAC address", nil)
	}

	if len(req.ClientMACs) > maxBulkDevices {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "client_macs cannot contain more than 100 devices", nil)
	}

	normalizedMACs := make([]string, 0, len(req.ClientMACs))
	seen := make(map[string]bool, len(req.ClientMACs))
	for _, mac := range req.ClientMACs {
		if mac == "" || !validateMAC(mac) {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid MAC address format", nil)
		}
		norm := normalizeMAC(mac)
		if seen[norm] {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Duplicate MAC address in client_macs", nil)
		}
		seen[norm] = true
		normalizedMACs = append(normalizedMACs, norm)
	}

	res, err := h.assignDevicesToGroup(c.Context(), subID, gID, normalizedMACs)
	if err != nil {
		if errors.Is(err, errGroupNotFound) {
			return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
		}
		if errors.Is(err, errDeviceAlreadyAssigned) {
			return sendError(c, fiber.StatusConflict, "device_already_assigned", "Device already assigned to another group", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupDeviceBulkWriteResponse{
		Devices:   res.devices,
		ConfigRaw: res.configRaw,
	})
}

func (h *ServiceHandler) GetDevice(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	mac := c.Params("client_mac")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}
	if !validateMAC(mac) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid MAC format", nil)
	}

	normalizedMAC := normalizeMAC(mac)

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	var d models.GroupDevice
	err = h.DB.Pool.QueryRow(c.Context(), `
		SELECT subscriber_id, group_id, client_mac, created_at, updated_at
		FROM pc_group_devices
		WHERE subscriber_id = $1 AND group_id = $2 AND client_mac = $3
	`, subID, gID, normalizedMAC).Scan(&d.SubscriberID, &d.GroupID, &d.ClientMAC, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "not_found", "Device assignment not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(d)
}

func (h *ServiceHandler) RemoveDevice(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	mac := c.Params("client_mac")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}
	if !validateMAC(mac) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid MAC format", nil)
	}

	normalizedMAC := normalizeMAC(mac)

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	var assigned bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2 AND client_mac = $3)", subID, gID, normalizedMAC).Scan(&assigned)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !assigned {
		return sendError(c, fiber.StatusNotFound, "not_found", "Device assignment not found", nil)
	}

	_, err = h.DB.Pool.Exec(c.Context(), "DELETE FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2 AND client_mac = $3", subID, gID, normalizedMAC)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ConfigRawResponse{
		ConfigRaw: cfgRaw,
	})
}

// Schedule Endpoints

func (h *ServiceHandler) ListSchedules(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}

	rows, err := h.DB.Pool.Query(c.Context(), `
		SELECT id, subscriber_id, config_index, name, description, enabled, action_type, target_kind, target_value, start_minute, stop_minute, weekdays, created_at, updated_at
		FROM pc_schedules
		WHERE subscriber_id = $1
		ORDER BY config_index ASC
	`, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer rows.Close()

	var schedules []models.Schedule
	for rows.Next() {
		var s models.Schedule
		var pgWeekdays []int16
		if err := rows.Scan(&s.ID, &s.SubscriberID, &s.ScheduleConfigIndex, &s.Name, &s.Description, &s.Enabled, &s.ActionType, &s.TargetKind, &s.TargetValue, &s.StartMinute, &s.StopMinute, &pgWeekdays, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		s.Weekdays = make([]int, len(pgWeekdays))
		for i, w := range pgWeekdays {
			s.Weekdays[i] = int(w)
		}
		schedules = append(schedules, s)
	}
	if err := rows.Err(); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if schedules == nil {
		schedules = []models.Schedule{}
	}
	return c.JSON(schedules)
}

func (h *ServiceHandler) CreateSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}

	var req models.ScheduleCreateRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"name", "description", "enabled", "action_type", "target_kind", "target_value", "start_minute", "stop_minute", "weekdays"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	// Request validations
	if code, err := validateScheduleRequest(models.ScheduleRequest(req), false); err != nil {
		return sendError(c, fiber.StatusBadRequest, code, err.Error(), nil)
	}

	// Check limits
	var count int
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT COUNT(*) FROM pc_schedules WHERE subscriber_id = $1", subID).Scan(&count)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if count >= getMaxSchedulesLimit() {
		return sendError(c, fiber.StatusConflict, "invalid_schedule", "Schedule limit reached", nil)
	}

	// Check duplicate name
	var exists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND name = $2)", subID, req.Name).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if exists {
		return sendError(c, fiber.StatusConflict, "invalid_schedule", "Duplicate schedule name", nil)
	}

	// Insert schedule with retry on config_index unique violation
	var nextIndex int
	sID := uuid.New().String()
	enabledVal := true
	if req.Enabled != nil {
		enabledVal = *req.Enabled
	}
	now := time.Now().UTC()

	pgWeekdays := make([]int16, len(req.Weekdays))
	for i, w := range req.Weekdays {
		pgWeekdays[i] = int16(w)
	}

	inserted := false
	for retry := 0; retry < 10; retry++ {
		err = h.DB.Pool.QueryRow(c.Context(), "SELECT COALESCE(MAX(config_index), 0) + 1 FROM pc_schedules WHERE subscriber_id = $1", subID).Scan(&nextIndex)
		if err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}

		_, err = h.DB.Pool.Exec(c.Context(), `
			INSERT INTO pc_schedules (id, subscriber_id, config_index, name, description, enabled, action_type, target_kind, target_value, start_minute, stop_minute, weekdays, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		`, sID, subID, nextIndex, req.Name, req.Description, enabledVal, req.ActionType, req.TargetKind, req.TargetValue, *req.StartMinute, *req.StopMinute, pgWeekdays, now, now)
		if err == nil {
			inserted = true
			break
		}

		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if !inserted {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", "Failed to allocate unique config index for schedule", nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ScheduleWriteResponse{
		Schedule: models.Schedule{
			ID:                  sID,
			SubscriberID:        subID,
			ScheduleConfigIndex: nextIndex,
			Name:                req.Name,
			Description:         req.Description,
			Enabled:             enabledVal,
			ActionType:          req.ActionType,
			TargetKind:          req.TargetKind,
			TargetValue:         req.TargetValue,
			StartMinute:         *req.StartMinute,
			StopMinute:          *req.StopMinute,
			Weekdays:            req.Weekdays,
			CreatedAt:           now,
			UpdatedAt:           now,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) GetSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	sID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(sID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var s models.Schedule
	var pgWeekdays []int16
	err := h.DB.Pool.QueryRow(c.Context(), `
		SELECT id, subscriber_id, config_index, name, description, enabled, action_type, target_kind, target_value, start_minute, stop_minute, weekdays, created_at, updated_at
		FROM pc_schedules
		WHERE subscriber_id = $1 AND id = $2
	`, subID, sID).Scan(&s.ID, &s.SubscriberID, &s.ScheduleConfigIndex, &s.Name, &s.Description, &s.Enabled, &s.ActionType, &s.TargetKind, &s.TargetValue, &s.StartMinute, &s.StopMinute, &pgWeekdays, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	s.Weekdays = make([]int, len(pgWeekdays))
	for i, w := range pgWeekdays {
		s.Weekdays[i] = int(w)
	}

	return c.JSON(s)
}

func (h *ServiceHandler) UpdateSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	sID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(sID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.SchedulePutRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"name", "description", "enabled", "action_type", "target_kind", "target_value", "start_minute", "stop_minute", "weekdays"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	// Request validations
	if code, err := validateScheduleRequest(models.ScheduleRequest(req), true); err != nil {
		return sendError(c, fiber.StatusBadRequest, code, err.Error(), nil)
	}

	// Check if exists
	var current models.Schedule
	err := h.DB.Pool.QueryRow(c.Context(), `
		SELECT id, subscriber_id, config_index, name, description, enabled, action_type, target_kind, target_value, start_minute, stop_minute, created_at, updated_at
		FROM pc_schedules
		WHERE subscriber_id = $1 AND id = $2
	`, subID, sID).Scan(&current.ID, &current.SubscriberID, &current.ScheduleConfigIndex, &current.Name, &current.Description, &current.Enabled, &current.ActionType, &current.TargetKind, &current.TargetValue, &current.StartMinute, &current.StopMinute, &current.CreatedAt, &current.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	// Check duplicate name
	var exists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND name = $2 AND id <> $3)", subID, req.Name, sID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if exists {
		return sendError(c, fiber.StatusConflict, "invalid_schedule", "Duplicate schedule name", nil)
	}

	now := time.Now().UTC()
	pgWeekdays := make([]int16, len(req.Weekdays))
	for i, w := range req.Weekdays {
		pgWeekdays[i] = int16(w)
	}

	_, err = h.DB.Pool.Exec(c.Context(), `
		UPDATE pc_schedules
		SET name = $1, description = $2, enabled = $3, action_type = $4, target_kind = $5, target_value = $6, start_minute = $7, stop_minute = $8, weekdays = $9, updated_at = $10
		WHERE subscriber_id = $11 AND id = $12
	`, req.Name, req.Description, *req.Enabled, req.ActionType, req.TargetKind, req.TargetValue, *req.StartMinute, *req.StopMinute, pgWeekdays, now, subID, sID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ScheduleWriteResponse{
		Schedule: models.Schedule{
			ID:                  sID,
			SubscriberID:        subID,
			ScheduleConfigIndex: current.ScheduleConfigIndex,
			Name:                req.Name,
			Description:         req.Description,
			Enabled:             *req.Enabled,
			ActionType:          req.ActionType,
			TargetKind:          req.TargetKind,
			TargetValue:         req.TargetValue,
			StartMinute:         *req.StartMinute,
			StopMinute:          *req.StopMinute,
			Weekdays:            req.Weekdays,
			CreatedAt:           current.CreatedAt,
			UpdatedAt:           now,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) DeleteSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	sID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(sID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, sID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
	}

	_, err = h.DB.Pool.Exec(c.Context(), "DELETE FROM pc_schedules WHERE subscriber_id = $1 AND id = $2", subID, sID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ConfigRawResponse{
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) ListScheduleGroups(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	schID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(schID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, schID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
	}

	// Aggregate only devices belonging to groups in this schedule.
	rows, err := h.DB.Pool.Query(c.Context(), `
		SELECT
			g.id,
			g.subscriber_id,
			g.config_index,
			g.name,
			g.description,
			g.created_at,
			g.updated_at,
			COALESCE(dc.device_count, 0) AS device_count
		FROM pc_groups g
		JOIN pc_group_schedules gs
			ON gs.subscriber_id = g.subscriber_id
			AND gs.group_id = g.id
		LEFT JOIN (
			SELECT
				d.group_id,
				COUNT(*) AS device_count
			FROM pc_group_devices d
			JOIN pc_group_schedules gs2
				ON gs2.subscriber_id = d.subscriber_id
			   AND gs2.group_id = d.group_id
			WHERE d.subscriber_id = $1
			  AND gs2.schedule_id = $2
			GROUP BY d.group_id
		) dc ON dc.group_id = g.id
		WHERE gs.subscriber_id = $1
			AND gs.schedule_id = $2
		ORDER BY g.config_index ASC
	`, subID, schID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer rows.Close()

	var groups []models.GroupWithDeviceCount
	for rows.Next() {
		var g models.GroupWithDeviceCount
		if err := rows.Scan(&g.ID, &g.SubscriberID, &g.GroupConfigIndex, &g.Name, &g.Description,
			&g.CreatedAt, &g.UpdatedAt, &g.DeviceCount); err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if groups == nil {
		groups = []models.GroupWithDeviceCount{}
	}
	return c.JSON(groups)
}

// maxBulkGroups is the maximum number of group IDs allowed in a single bulk schedule-group link request.
const maxBulkGroups = 20

// maxConcurrentLinkRetries bounds full-transaction retries when a concurrent unlink removes
// an unresolved link between ON CONFLICT skip and the follow-up timestamp lookup.
const maxConcurrentLinkRetries = 2

var (
	errScheduleNotFound         = errors.New("schedule_not_found")
	errConcurrentLinkConflict = errors.New("concurrent_link_conflict")
)

type scheduleGroupLinkResult struct {
	links     []models.GroupScheduleLink
	configRaw []models.ConfigRawCommand
}

type unresolvedLinksFetcher func(ctx context.Context, tx pgx.Tx, subID, schID string, unresolvedIDs []string) (map[string]time.Time, error)

type linkGroupsTestHooks struct {
	afterExistingLookup func()
	fetchUnresolved     unresolvedLinksFetcher
}

func fetchUnresolvedGroupLinks(ctx context.Context, tx pgx.Tx, subID, schID string, unresolvedIDs []string) (map[string]time.Time, error) {
	uRows, err := tx.Query(ctx, `
		SELECT group_id::text, created_at
		FROM pc_group_schedules
		WHERE subscriber_id = $1 AND schedule_id = $2 AND group_id = ANY($3::uuid[])
	`, subID, schID, unresolvedIDs)
	if err != nil {
		return nil, err
	}
	resolved := make(map[string]time.Time, len(unresolvedIDs))
	for uRows.Next() {
		var gid string
		var createdAt time.Time
		if err := uRows.Scan(&gid, &createdAt); err != nil {
			uRows.Close()
			return nil, err
		}
		resolved[strings.ToLower(gid)] = createdAt
	}
	uRows.Close()
	if err := uRows.Err(); err != nil {
		return nil, err
	}
	return resolved, nil
}

func (h *ServiceHandler) linkGroupsToSchedule(ctx context.Context, subID, schID string, groupIDs []string) (*scheduleGroupLinkResult, error) {
	return h.linkGroupsToScheduleWithHooks(ctx, subID, schID, groupIDs, linkGroupsTestHooks{})
}

func (h *ServiceHandler) linkGroupsToScheduleWithHooks(ctx context.Context, subID, schID string, groupIDs []string, hooks linkGroupsTestHooks) (*scheduleGroupLinkResult, error) {
	for attempt := 0; attempt <= maxConcurrentLinkRetries; attempt++ {
		res, err := h.linkGroupsToScheduleOnce(ctx, subID, schID, groupIDs, hooks)
		if errors.Is(err, errConcurrentLinkConflict) && attempt < maxConcurrentLinkRetries {
			continue
		}
		return res, err
	}
	return nil, errConcurrentLinkConflict
}

func (h *ServiceHandler) linkGroupsToScheduleOnce(ctx context.Context, subID, schID string, groupIDs []string, hooks linkGroupsTestHooks) (*scheduleGroupLinkResult, error) {
	tx, err := h.DB.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var scheduleExists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, schID).Scan(&scheduleExists); err != nil {
		return nil, err
	}
	if !scheduleExists {
		return nil, errScheduleNotFound
	}

	// Verify all requested groups exist and belong to this subscriber in a single query.
	gRows, err := tx.Query(ctx, `
		SELECT id::text
		FROM pc_groups
		WHERE subscriber_id = $1 AND id = ANY($2::uuid[])
	`, subID, groupIDs)
	if err != nil {
		return nil, err
	}
	foundGroups := make(map[string]bool, len(groupIDs))
	for gRows.Next() {
		var id string
		if err := gRows.Scan(&id); err != nil {
			gRows.Close()
			return nil, err
		}
		foundGroups[strings.ToLower(id)] = true
	}
	gRows.Close()
	if err := gRows.Err(); err != nil {
		return nil, err
	}
	if len(foundGroups) != len(groupIDs) {
		return nil, errGroupNotFound
	}

	// Load existing links for this schedule in a single query so already-linked groups remain idempotent.
	existingRows, err := tx.Query(ctx, `
		SELECT group_id::text, created_at
		FROM pc_group_schedules
		WHERE subscriber_id = $1 AND schedule_id = $2 AND group_id = ANY($3::uuid[])
	`, subID, schID, groupIDs)
	if err != nil {
		return nil, err
	}
	existingLinks := make(map[string]time.Time, len(groupIDs))
	for existingRows.Next() {
		var gid string
		var createdAt time.Time
		if err := existingRows.Scan(&gid, &createdAt); err != nil {
			existingRows.Close()
			return nil, err
		}
		existingLinks[strings.ToLower(gid)] = createdAt
	}
	existingRows.Close()
	if err := existingRows.Err(); err != nil {
		return nil, err
	}

	if hooks.afterExistingLookup != nil {
		hooks.afterExistingLookup()
	}

	// Insert missing links in deterministic ascending UUID order using a single batch query
	// to avoid N round trips and prevent deadlocks under concurrent reversed batches.
	missingIDs := make([]string, 0, len(groupIDs))
	for _, gID := range groupIDs {
		if _, ok := existingLinks[gID]; !ok {
			missingIDs = append(missingIDs, gID)
		}
	}

	if len(missingIDs) > 0 {
		now := time.Now().UTC()
		insRows, err := tx.Query(ctx, `
			INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
			SELECT $1, gid, $2, $3
			FROM unnest($4::uuid[]) AS gid
			ORDER BY gid ASC
			ON CONFLICT (subscriber_id, group_id, schedule_id) DO NOTHING
			RETURNING group_id::text, created_at
		`, subID, schID, now, missingIDs)
		if err != nil {
			return nil, err
		}
		for insRows.Next() {
			var gid string
			var insertedAt time.Time
			if err := insRows.Scan(&gid, &insertedAt); err != nil {
				insRows.Close()
				return nil, err
			}
			existingLinks[strings.ToLower(gid)] = insertedAt
		}
		insRows.Close()
		if err := insRows.Err(); err != nil {
			return nil, err
		}

		// Collect any links inserted concurrently by another transaction and fetch their timestamps in one query.
		unresolvedIDs := make([]string, 0)
		for _, gID := range missingIDs {
			if _, ok := existingLinks[gID]; !ok {
				unresolvedIDs = append(unresolvedIDs, gID)
			}
		}
		if len(unresolvedIDs) > 0 {
			fetcher := hooks.fetchUnresolved
			if fetcher == nil {
				fetcher = fetchUnresolvedGroupLinks
			}
			resolved, err := fetcher(ctx, tx, subID, schID, unresolvedIDs)
			if err != nil {
				return nil, err
			}
			for gid, createdAt := range resolved {
				existingLinks[strings.ToLower(gid)] = createdAt
			}
		}
	}

	// Build response links in the caller's original request order and verify every
	// timestamp is present and non-zero before committing the transaction.
	resultLinks := make([]models.GroupScheduleLink, 0, len(groupIDs))
	for _, gID := range groupIDs {
		createdAt, ok := existingLinks[gID]
		if !ok || createdAt.IsZero() {
			return nil, errConcurrentLinkConflict
		}
		resultLinks = append(resultLinks, models.GroupScheduleLink{
			SubscriberID: subID,
			GroupID:      gID,
			ScheduleID:   schID,
			CreatedAt:    createdAt,
		})
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	// Render config-raw once and reconcile pc_policy_state against that exact snapshot.
	// When no commands exist, emit an explicit [] only for an actual transition to empty
	// policy; otherwise return JSON null so UserPortal treats the call as a no-op with zero
	// gateway calls. Always return nonempty snapshots so gateway-failure retries can recover.
	cfgRaw, err := renderConfigRaw(ctx, h.DB, subID)
	if err != nil {
		return nil, err
	}
	changed, err := reconcilePolicyHash(ctx, h.DB, subID, cfgRaw)
	if err != nil {
		return nil, err
	}
	if len(cfgRaw) == 0 {
		if changed {
			cfgRaw = []models.ConfigRawCommand{}
		} else {
			cfgRaw = nil
		}
	}

	return &scheduleGroupLinkResult{
		links:     resultLinks,
		configRaw: cfgRaw,
	}, nil
}

func (h *ServiceHandler) LinkScheduleGroups(c fiber.Ctx) error {
	subUUID, err := uuid.Parse(c.Params("subscriber_id"))
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}
	schUUID, err := uuid.Parse(c.Params("schedule_id"))
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}
	subID := subUUID.String()
	schID := schUUID.String()

	var req models.ScheduleGroupLinkRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	if err := validateExtraFields(c.Body(), []string{"group_ids"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if len(req.GroupIDs) == 0 {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "group_ids is required and must contain at least one group ID", nil)
	}

	if len(req.GroupIDs) > maxBulkGroups {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", fmt.Sprintf("group_ids cannot contain more than %d groups", maxBulkGroups), nil)
	}

	normalizedGroupIDs := make([]string, 0, len(req.GroupIDs))
	seen := make(map[string]bool, len(req.GroupIDs))
	for _, rawID := range req.GroupIDs {
		parsed, err := uuid.Parse(rawID)
		if err != nil {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid group UUID format", nil)
		}
		norm := parsed.String()
		if seen[norm] {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Duplicate group_id in group_ids", nil)
		}
		seen[norm] = true
		normalizedGroupIDs = append(normalizedGroupIDs, norm)
	}

	res, err := h.linkGroupsToSchedule(c.Context(), subID, schID, normalizedGroupIDs)
	if err != nil {
		if errors.Is(err, errScheduleNotFound) {
			return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
		}
		if errors.Is(err, errGroupNotFound) {
			return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
		}
		if errors.Is(err, errConcurrentLinkConflict) {
			return sendError(c, fiber.StatusConflict, "conflict", "Concurrent link modification prevented completing the request; please retry", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ScheduleGroupLinkResponse{
		Links:     res.links,
		ConfigRaw: res.configRaw,
	})
}

// Group-Schedule Link Endpoints

func (h *ServiceHandler) ListLinkedSchedules(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	rows, err := h.DB.Pool.Query(c.Context(), `
		SELECT s.id, s.subscriber_id, s.config_index, s.name, s.description, s.enabled, s.action_type, s.target_kind, s.target_value, s.start_minute, s.stop_minute, s.weekdays, s.created_at, s.updated_at
		FROM pc_schedules s
		JOIN pc_group_schedules gs ON s.id = gs.schedule_id
		WHERE gs.subscriber_id = $1 AND gs.group_id = $2
		ORDER BY s.config_index ASC
	`, subID, gID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer rows.Close()

	var schedules []models.Schedule
	for rows.Next() {
		var s models.Schedule
		var pgWeekdays []int16
		if err := rows.Scan(&s.ID, &s.SubscriberID, &s.ScheduleConfigIndex, &s.Name, &s.Description, &s.Enabled, &s.ActionType, &s.TargetKind, &s.TargetValue, &s.StartMinute, &s.StopMinute, &pgWeekdays, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		s.Weekdays = make([]int, len(pgWeekdays))
		for i, w := range pgWeekdays {
			s.Weekdays[i] = int(w)
		}
		schedules = append(schedules, s)
	}
	if err := rows.Err(); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	if schedules == nil {
		schedules = []models.Schedule{}
	}
	return c.JSON(schedules)
}

func (h *ServiceHandler) LinkSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.GroupScheduleLinkRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"schedule_id"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	if req.ScheduleID == "" || !validateUUID(req.ScheduleID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Valid schedule_id is required", nil)
	}

	// Check group exists
	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	// Check schedule exists
	var sExists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, req.ScheduleID).Scan(&sExists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !sExists {
		return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
	}

	// Insert link idempotent
	var linkExists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_group_schedules WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3)", subID, gID, req.ScheduleID).Scan(&linkExists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	var createdAt time.Time
	if linkExists {
		_ = h.DB.Pool.QueryRow(c.Context(), "SELECT created_at FROM pc_group_schedules WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3", subID, gID, req.ScheduleID).Scan(&createdAt)
		return c.JSON(models.GroupScheduleWriteResponse{
			GroupScheduleLink: models.GroupScheduleLink{
				SubscriberID: subID,
				GroupID:      gID,
				ScheduleID:   req.ScheduleID,
				CreatedAt:    createdAt,
			},
			ConfigRaw: nil,
		})
	}

	now := time.Now().UTC()
	_, err = h.DB.Pool.Exec(c.Context(), `
		INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
		VALUES ($1, $2, $3, $4)
	`, subID, gID, req.ScheduleID, now)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupScheduleWriteResponse{
		GroupScheduleLink: models.GroupScheduleLink{
			SubscriberID: subID,
			GroupID:      gID,
			ScheduleID:   req.ScheduleID,
			CreatedAt:    now,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) UnlinkSchedule(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	sID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(gID) || !validateUUID(sID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	var linkExists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_group_schedules WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3)", subID, gID, sID).Scan(&linkExists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !linkExists {
		return sendError(c, fiber.StatusNotFound, "group_schedule_link_not_found", "Group schedule link not found", nil)
	}

	_, err = h.DB.Pool.Exec(c.Context(), "DELETE FROM pc_group_schedules WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3", subID, gID, sID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ConfigRawResponse{
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) ReplaceSchedules(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	if !validateUUID(subID) || !validateUUID(gID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var req models.GroupScheduleReplaceRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	if req.ScheduleIDs == nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Missing required field 'schedule_ids'", nil)
	}

	// Validate extra fields
	if err := validateExtraFields(c.Body(), []string{"schedule_ids"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	// Check group exists
	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	// Verify all schedule IDs are distinct
	idMap := make(map[string]bool)
	for _, id := range *req.ScheduleIDs {
		if !validateUUID(id) {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid schedule UUID format", nil)
		}
		if idMap[id] {
			return sendError(c, fiber.StatusBadRequest, "invalid_request", "Duplicate schedule_ids in replace request", nil)
		}
		idMap[id] = true
	}

	// Verify all schedules exist and belong to the same subscriber
	for _, id := range *req.ScheduleIDs {
		var sExists bool
		err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, id).Scan(&sExists)
		if err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		if !sExists {
			return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
		}
	}

	// Perform replacement in transaction
	tx, err := h.DB.Pool.Begin(c.Context())
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	defer tx.Rollback(c.Context())

	_, err = tx.Exec(c.Context(), "DELETE FROM pc_group_schedules WHERE subscriber_id = $1 AND group_id = $2", subID, gID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	now := time.Now().UTC()
	var links []models.GroupScheduleLink
	for _, id := range *req.ScheduleIDs {
		_, err = tx.Exec(c.Context(), `
			INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
			VALUES ($1, $2, $3, $4)
		`, subID, gID, id, now)
		if err != nil {
			return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
		}
		links = append(links, models.GroupScheduleLink{
			SubscriberID: subID,
			GroupID:      gID,
			ScheduleID:   id,
			CreatedAt:    now,
		})
	}

	if err := tx.Commit(c.Context()); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.GroupScheduleReplaceResponse{
		Links:     links,
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) GetGroupScheduleLink(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	gID := c.Params("group_id")
	sID := c.Params("schedule_id")
	if !validateUUID(subID) || !validateUUID(gID) || !validateUUID(sID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid UUID format", nil)
	}

	var exists bool
	err := h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_groups WHERE subscriber_id = $1 AND id = $2)", subID, gID).Scan(&exists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !exists {
		return sendError(c, fiber.StatusNotFound, "group_not_found", "Group not found", nil)
	}

	var sExists bool
	err = h.DB.Pool.QueryRow(c.Context(), "SELECT EXISTS(SELECT 1 FROM pc_schedules WHERE subscriber_id = $1 AND id = $2)", subID, sID).Scan(&sExists)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}
	if !sExists {
		return sendError(c, fiber.StatusNotFound, "schedule_not_found", "Schedule not found", nil)
	}

	var link models.GroupScheduleLink
	err = h.DB.Pool.QueryRow(c.Context(), `
		SELECT subscriber_id, group_id, schedule_id, created_at
		FROM pc_group_schedules
		WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3
	`, subID, gID, sID).Scan(&link.SubscriberID, &link.GroupID, &link.ScheduleID, &link.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sendError(c, fiber.StatusNotFound, "not_found", "Link not found", nil)
		}
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(link)
}

func (h *ServiceHandler) cleanupExpiredClientAccess(ctx context.Context, subscriberID string) error {
	now := time.Now().UTC()
	localDateStr := now.Format("2006-01-02")
	localTimeStr := now.Format("15:04:05")
	isoNowStr := now.Format("2006-01-02T15:04:05")

	_, err := h.DB.Pool.Exec(ctx, `
		DELETE FROM pc_client_access
		WHERE subscriber_id = $1
		  AND (
		      (expires_at IS NOT NULL AND expires_at <= $4)
		      OR (
		          expires_at IS NULL
		          AND start_date IS NOT NULL
		          AND stop_date IS NOT NULL
		          AND (
		              (start_date NOT LIKE '%T%' AND $2 > start_date)
		              OR (start_date NOT LIKE '%T%' AND $2 = start_date AND stop_time IS NOT NULL AND $3 >= stop_time)
		              OR (stop_date LIKE '%T%' AND stop_date <= $5)
		          )
		      )
		  )
	`, subscriberID, localDateStr, localTimeStr, now, isoNowStr)
	return err
}

func (h *ServiceHandler) CreateClientAccess(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}

	var req models.ClientAccessCreateRequest
	if err := c.Bind().JSON(&req); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Malformed JSON body", nil)
	}

	if err := validateExtraFields(c.Body(), []string{"client_mac", "start_date", "stop_date", "start_time", "stop_time"}); err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	now := time.Now().UTC()
	startsAt, expiresAt, err := validateAndComputeTimestamps(c.Body(), req, now)
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", err.Error(), nil)
	}

	// before insert, clean expired client-access rows for this subscriber
	if err := h.cleanupExpiredClientAccess(c.Context(), subID); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	normalizedMAC := normalizeMAC(req.ClientMAC)

	var createdAt, updatedAt time.Time
	err = h.DB.Pool.QueryRow(c.Context(), `
		INSERT INTO pc_client_access (subscriber_id, client_mac, start_date, stop_date, start_time, stop_time, starts_at, expires_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		ON CONFLICT (subscriber_id, client_mac)
		DO UPDATE SET
			start_date = EXCLUDED.start_date,
			stop_date = EXCLUDED.stop_date,
			start_time = EXCLUDED.start_time,
			stop_time = EXCLUDED.stop_time,
			starts_at = EXCLUDED.starts_at,
			expires_at = EXCLUDED.expires_at,
			updated_at = EXCLUDED.updated_at
		RETURNING created_at, updated_at
	`, subID, normalizedMAC, req.StartDate, req.StopDate, req.StartTime, req.StopTime, startsAt, expiresAt, now).Scan(&createdAt, &updatedAt)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ClientAccessWriteResponse{
		ClientAccessState: models.ClientAccessState{
			SubscriberID: subID,
			ClientMAC:    normalizedMAC,
			StartDate:    req.StartDate,
			StopDate:     req.StopDate,
			StartTime:    req.StartTime,
			StopTime:     req.StopTime,
			CreatedAt:    createdAt,
			UpdatedAt:    updatedAt,
		},
		ConfigRaw: cfgRaw,
	})
}

func (h *ServiceHandler) DeleteClientAccess(c fiber.Ctx) error {
	subID := c.Params("subscriber_id")
	mac := c.Params("client_mac")
	if !validateUUID(subID) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid subscriber UUID format", nil)
	}
	if !validateMAC(mac) {
		return sendError(c, fiber.StatusBadRequest, "invalid_request", "Invalid MAC address format", nil)
	}

	// before delete, clean expired client-access rows for this subscriber
	if err := h.cleanupExpiredClientAccess(c.Context(), subID); err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	normalizedMAC := normalizeMAC(mac)

	_, err := h.DB.Pool.Exec(c.Context(), `
		DELETE FROM pc_client_access
		WHERE subscriber_id = $1 AND client_mac = $2
	`, subID, normalizedMAC)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	cfgRaw, _, err := handleConfigRaw(c.Context(), h.DB, subID)
	if err != nil {
		return sendError(c, fiber.StatusInternalServerError, "storage_failure", err.Error(), nil)
	}

	return c.JSON(models.ConfigRawResponse{
		ConfigRaw: cfgRaw,
	})
}

func validateAndComputeTimestamps(body []byte, req models.ClientAccessCreateRequest, now time.Time) (*time.Time, *time.Time, error) {
	if req.ClientMAC == "" {
		return nil, nil, fmt.Errorf("Missing required fields")
	}

	if !validateMAC(req.ClientMAC) {
		return nil, nil, fmt.Errorf("Invalid MAC address format")
	}

	var rawMap map[string]json.RawMessage
	if len(body) > 0 {
		_ = json.Unmarshal(body, &rawMap)
	} else {
		body, _ = json.Marshal(req)
		_ = json.Unmarshal(body, &rawMap)
	}

	_, hasStartDateKey := rawMap["start_date"]
	_, hasStopDateKey := rawMap["stop_date"]
	_, hasStartTimeKey := rawMap["start_time"]
	_, hasStopTimeKey := rawMap["stop_time"]

	countKeys := 0
	if hasStartDateKey {
		countKeys++
	}
	if hasStopDateKey {
		countKeys++
	}
	if hasStartTimeKey {
		countKeys++
	}
	if hasStopTimeKey {
		countKeys++
	}

	if countKeys == 0 {
		return nil, nil, nil
	}

	// Support strict canonical ISO-8601 mode: YYYY-MM-DDTHH:MM:SS (UTC, no suffix/fractional seconds) with start_time/stop_time omitted
	if hasStartDateKey && hasStopDateKey && !hasStartTimeKey && !hasStopTimeKey {
		if req.StartDate == nil || req.StopDate == nil {
			return nil, nil, fmt.Errorf("Missing required fields")
		}
		startDate := *req.StartDate
		stopDate := *req.StopDate
		if startDate == "" || stopDate == "" {
			return nil, nil, fmt.Errorf("Missing required fields")
		}

		if strings.Contains(startDate, "T") || strings.Contains(stopDate, "T") {
			tStart, err1 := parseCanonicalISOUTC(startDate)
			tStop, err2 := parseCanonicalISOUTC(stopDate)
			if err1 != nil || err2 != nil {
				return nil, nil, fmt.Errorf("Invalid date format")
			}

			if !tStop.After(tStart) {
				return nil, nil, fmt.Errorf("stop_date must be strictly after start_date")
			}

			if tStop.Sub(tStart) > maxClientAccessDuration {
				return nil, nil, fmt.Errorf("Client-access duration must not exceed 30 days (43200 minutes)")
			}

			if !now.Before(tStop) {
				return nil, nil, fmt.Errorf("Cannot create an already expired client-access time window")
			}

			return &tStart, &tStop, nil
		}
	}

	if countKeys != 4 {
		return nil, nil, fmt.Errorf("Missing required fields")
	}

	if req.StartDate == nil || req.StopDate == nil || req.StartTime == nil || req.StopTime == nil {
		return nil, nil, fmt.Errorf("Missing required fields")
	}

	startDate := *req.StartDate
	stopDate := *req.StopDate
	startTime := *req.StartTime
	stopTime := *req.StopTime

	if startDate == "" || stopDate == "" || startTime == "" || stopTime == "" {
		return nil, nil, fmt.Errorf("Missing required fields")
	}

	if !dateRegex.MatchString(startDate) || !dateRegex.MatchString(stopDate) {
		return nil, nil, fmt.Errorf("Invalid date format")
	}
	tStartDate, err1 := time.Parse("2006-01-02", startDate)
	tStopDate, err2 := time.Parse("2006-01-02", stopDate)
	if err1 != nil || err2 != nil {
		return nil, nil, fmt.Errorf("Invalid date format")
	}

	if !timeRegex.MatchString(startTime) || !timeRegex.MatchString(stopTime) {
		return nil, nil, fmt.Errorf("Invalid time format")
	}

	tStartTime, err3 := time.Parse("15:04:05", startTime)
	tStopTime, err4 := time.Parse("15:04:05", stopTime)
	if err3 != nil || err4 != nil {
		return nil, nil, fmt.Errorf("Invalid time format")
	}

	if !tStopDate.Equal(tStartDate.AddDate(0, 0, 1)) {
		return nil, nil, fmt.Errorf("stop_date must be exactly the next calendar date after start_date (e.g., if start_date is %s, stop_date must be %s)", startDate, tStartDate.AddDate(0, 0, 1).Format("2006-01-02"))
	}

	if !tStopTime.After(tStartTime) {
		return nil, nil, fmt.Errorf("stop_time must be strictly greater than start_time")
	}

	if isClientAccessExpired(now.UTC(), startDate, stopTime) {
		return nil, nil, fmt.Errorf("Cannot create an already expired client-access time window")
	}

	tStart := time.Date(tStartDate.Year(), tStartDate.Month(), tStartDate.Day(), tStartTime.Hour(), tStartTime.Minute(), tStartTime.Second(), 0, time.UTC)
	tStop := time.Date(tStartDate.Year(), tStartDate.Month(), tStartDate.Day(), tStopTime.Hour(), tStopTime.Minute(), tStopTime.Second(), 0, time.UTC)
	return &tStart, &tStop, nil
}

func validateClientAccessRequest(body []byte, req models.ClientAccessCreateRequest, now time.Time) error {
	_, _, err := validateAndComputeTimestamps(body, req, now)
	return err
}
