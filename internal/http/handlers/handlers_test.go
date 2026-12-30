package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/routerarchitects/mango-parental-control/internal/config"
	"github.com/routerarchitects/mango-parental-control/internal/db"
	"github.com/routerarchitects/mango-parental-control/internal/models"
)

// Generic helper to get a pointer to any value
func ptr[T any](v T) *T { return &v }

func TestIdentifierHelpers(t *testing.T) {
	// UUID validation tests
	uuidTests := []struct {
		input string
		want  bool
	}{
		{"123e4567-e89b-12d3-a456-426614174000", true},
		{"invalid-uuid-format", false},
		{"", false},
	}
	for _, tt := range uuidTests {
		if got := validateUUID(tt.input); got != tt.want {
			t.Errorf("validateUUID(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}

	// MAC validation tests
	macTests := []struct {
		input string
		want  bool
	}{
		{"00:11:22:33:44:55", true},
		{"AA:BB:CC:DD:EE:FF", true},
		{"aA:Bb:cC:Dd:eE:fF", true},
		{"00:11:22:33:44", false},
		{"00:11:22:33:44:55:66", false},
		{"00:11:22:33:44:5G", false},
		{"00-11-22-33-44-55", false},
		{"", false},
	}
	for _, tt := range macTests {
		if got := validateMAC(tt.input); got != tt.want {
			t.Errorf("validateMAC(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}

	// MAC normalization tests
	normTests := []struct {
		input string
		want  string
	}{
		{"00:aa:bb:cc:dd:ee", "00:AA:BB:CC:DD:EE"},
		{"00:AA:BB:CC:DD:EE", "00:AA:BB:CC:DD:EE"},
		{"00:Aa:Bb:Cc:Dd:Ee", "00:AA:BB:CC:DD:EE"},
	}
	for _, tt := range normTests {
		if got := normalizeMAC(tt.input); got != tt.want {
			t.Errorf("normalizeMAC(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestValidateExtraFields(t *testing.T) {
	allowed := []string{"name", "description", "enabled"}
	tests := []struct {
		body    string
		wantErr bool
	}{
		{`{"name": "test", "description": "desc"}`, false},
		{`{"name": "test", "description": "desc", "enabled": true}`, false},
		{`{"name": "test", "extra": "value"}`, true},
		{`{"name": "test",`, true},
	}
	for _, tt := range tests {
		if err := validateExtraFields([]byte(tt.body), allowed); (err != nil) != tt.wantErr {
			t.Errorf("validateExtraFields(%s) error = %v, wantErr %v", tt.body, err, tt.wantErr)
		}
	}
}

func TestValidateScheduleRequest(t *testing.T) {
	baseReq := models.ScheduleRequest{
		Name:        "Base Schedule",
		ActionType:  "BLOCK",
		TargetKind:  "INTERNET",
		StartMinute: ptr(0),
		StopMinute:  ptr(1439),
		Weekdays:    []int{1, 2, 3},
		Enabled:     ptr(true),
	}

	tests := []struct {
		name     string
		modify   func(*models.ScheduleRequest)
		isUpdate bool
		wantErr  bool
	}{
		{"Valid Internet Request", nil, false, false},
		{"Valid App Request (YouTube)", func(r *models.ScheduleRequest) {
			r.TargetKind = "APP"
			r.TargetValue = ptr("YOUTUBE")
			r.StartMinute = ptr(540)
			r.StopMinute = ptr(1020)
			r.Weekdays = []int{0, 6}
		}, false, false},
		{"Valid App Request (YouTube case insensitive)", func(r *models.ScheduleRequest) {
			r.TargetKind = "APP"
			r.TargetValue = ptr("youtube")
		}, false, false},
		{"Missing Name", func(r *models.ScheduleRequest) { r.Name = "" }, false, true},
		{"Missing ActionType", func(r *models.ScheduleRequest) { r.ActionType = "" }, false, true},
		{"Missing TargetKind", func(r *models.ScheduleRequest) { r.TargetKind = "" }, false, true},
		{"Missing StartMinute", func(r *models.ScheduleRequest) { r.StartMinute = nil }, false, true},
		{"Missing StopMinute", func(r *models.ScheduleRequest) { r.StopMinute = nil }, false, true},
		{"Missing Weekdays", func(r *models.ScheduleRequest) { r.Weekdays = nil }, false, true},
		{"Missing Enabled on Update", func(r *models.ScheduleRequest) { r.Enabled = nil }, true, true},
		{"Missing Enabled on Create (allowed)", func(r *models.ScheduleRequest) { r.Enabled = nil }, false, false},
		{"Invalid ActionType", func(r *models.ScheduleRequest) { r.ActionType = "ALLOW" }, false, true},
		{"Invalid TargetKind", func(r *models.ScheduleRequest) { r.TargetKind = "DOMAIN" }, false, true},
		{"StartMinute negative", func(r *models.ScheduleRequest) { r.StartMinute = ptr(-1) }, false, true},
		{"StartMinute out of range", func(r *models.ScheduleRequest) { r.StartMinute = ptr(1440) }, false, true},
		{"StopMinute out of range", func(r *models.ScheduleRequest) { r.StopMinute = ptr(2000) }, false, true},
		{"Start and Stop minutes equal", func(r *models.ScheduleRequest) { r.StartMinute = ptr(60); r.StopMinute = ptr(60) }, false, true},
		{"Weekday negative", func(r *models.ScheduleRequest) { r.Weekdays = []int{-1} }, false, true},
		{"Weekday out of range", func(r *models.ScheduleRequest) { r.Weekdays = []int{7} }, false, true},
		{"Duplicate weekday", func(r *models.ScheduleRequest) { r.Weekdays = []int{1, 2, 1} }, false, true},
		{"Target value provided for INTERNET", func(r *models.ScheduleRequest) { r.TargetValue = ptr("some-value") }, false, true},
		{"Target value missing for APP", func(r *models.ScheduleRequest) { r.TargetKind = "APP"; r.TargetValue = nil }, false, true},
		{"Target value empty for APP", func(r *models.ScheduleRequest) { r.TargetKind = "APP"; r.TargetValue = ptr("") }, false, true},
		{"Unsupported APP value", func(r *models.ScheduleRequest) { r.TargetKind = "APP"; r.TargetValue = ptr("NETFLIX") }, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := baseReq
			if baseReq.Weekdays != nil {
				req.Weekdays = append([]int(nil), baseReq.Weekdays...)
			}
			if tt.modify != nil {
				tt.modify(&req)
			}
			_, err := validateScheduleRequest(req, tt.isUpdate)
			if (err != nil) != tt.wantErr {
				t.Errorf("%s: validateScheduleRequest() error = %v, wantErr %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func TestFormatAndRender(t *testing.T) {
	// Minute Formatting
	minTests := []struct {
		input int
		want  string
	}{
		{0, "00:00:00"},
		{5, "00:05:00"},
		{65, "01:05:00"},
		{725, "12:05:00"},
		{1439, "23:59:00"},
	}
	for _, tt := range minTests {
		if got := formatMinute(tt.input); got != tt.want {
			t.Errorf("formatMinute(%d) = %q, want %q", tt.input, got, tt.want)
		}
	}

	// Weekdays Rendering
	wkTests := []struct {
		input []int
		want  string
	}{
		{[]int{}, "''"},
		{[]int{1}, "'Mon'"},
		{[]int{5, 0, 3}, "'Sun Wed Fri'"},
		{[]int{0, 1, 2, 3, 4, 5, 6}, "'Sun Mon Tue Wed Thu Fri Sat'"},
		{[]int{0, 7, 2, -1}, "'Sun Tue'"},
	}
	for _, tt := range wkTests {
		if got := renderWeekdays(tt.input); got != tt.want {
			t.Errorf("renderWeekdays(%v) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestDefaultsAndLimits(t *testing.T) {
	defer func() {
		os.Unsetenv("PC_RENDER_DEFAULTS_FILE")
		os.Unsetenv("PC_FIREWALL_DEFAULT_SRC")
		os.Unsetenv("PC_FIREWALL_DEFAULT_DEST")
		os.Unsetenv("PC_FIREWALL_DEFAULT_FAMILY")
		os.Unsetenv("PC_FIREWALL_DEFAULT_PROTO")
		os.Unsetenv("PC_FIREWALL_DEFAULT_TARGET")
		os.Unsetenv("PC_MAX_GROUPS_LIMIT")
		os.Unsetenv("PC_MAX_SCHEDULES_LIMIT")
	}()

	// 1. Test loadFirewallDefaults from YAML file
	tempFile := filepath.Join(t.TempDir(), "test-defaults.yaml")
	defaultsData := []byte("firewall_defaults:\n  src: \"temp_src\"\n  dest: \"temp_dest\"\n  family: \"temp_family\"\n  proto: \"temp_proto\"\n  target: \"temp_target\"\n")
	_ = os.WriteFile(tempFile, defaultsData, 0644)
	os.Setenv("PC_RENDER_DEFAULTS_FILE", tempFile)

	fd := loadFirewallDefaults()
	if fd.Src != "temp_src" || fd.Dest != "temp_dest" || fd.Target != "temp_target" {
		t.Errorf("loadFirewallDefaults from file failed: %+v", fd)
	}

	// 2. Test environment variable overrides
	os.Setenv("PC_FIREWALL_DEFAULT_SRC", "env_src")
	fdEnv := loadFirewallDefaults()
	if fdEnv.Src != "env_src" {
		t.Errorf("loadFirewallDefaults env override failed: %+v", fdEnv)
	}

	// 3. Test Limits Fallback
	os.Unsetenv("PC_MAX_GROUPS_LIMIT")
	if getMaxGroupsLimit() != 20 || getMaxSchedulesLimit() != 20 {
		t.Error("expected default limits to be 20")
	}

	// 4. Test Limits overrides
	os.Setenv("PC_MAX_GROUPS_LIMIT", "50")
	os.Setenv("PC_MAX_SCHEDULES_LIMIT", "invalid")
	if getMaxGroupsLimit() != 50 || getMaxSchedulesLimit() != 20 {
		t.Errorf("limit overrides failed: groups=%d, schedules=%d", getMaxGroupsLimit(), getMaxSchedulesLimit())
	}
}

func TestGroupModelSerialization(t *testing.T) {
	now := time.Now().UTC()
	desc := "Sample description"

	// 1. Base Group must NOT have device_count in its JSON output
	baseGroup := models.Group{
		ID:               "11111111-1111-1111-1111-111111111111",
		SubscriberID:     "22222222-2222-2222-2222-222222222222",
		GroupConfigIndex: 1,
		Name:             "Kids Devices",
		Description:      &desc,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	baseBytes, err := json.Marshal(baseGroup)
	if err != nil {
		t.Fatalf("failed to marshal base Group: %v", err)
	}

	var baseMap map[string]any
	if err := json.Unmarshal(baseBytes, &baseMap); err != nil {
		t.Fatalf("failed to unmarshal base Group map: %v", err)
	}

	if _, exists := baseMap["device_count"]; exists {
		t.Errorf("models.Group must NOT serialize device_count, got: %v", baseMap["device_count"])
	}

	// 2. GroupWithDeviceCount MUST have device_count in its JSON output
	groupWithCount := models.GroupWithDeviceCount{
		Group:       baseGroup,
		DeviceCount: 5,
	}

	withCountBytes, err := json.Marshal(groupWithCount)
	if err != nil {
		t.Fatalf("failed to marshal GroupWithDeviceCount: %v", err)
	}

	var withCountMap map[string]any
	if err := json.Unmarshal(withCountBytes, &withCountMap); err != nil {
		t.Fatalf("failed to unmarshal GroupWithDeviceCount map: %v", err)
	}

	val, exists := withCountMap["device_count"]
	if !exists {
		t.Error("models.GroupWithDeviceCount MUST serialize device_count, but field was missing")
	} else if countFloat, ok := val.(float64); !ok || int(countFloat) != 5 {
		t.Errorf("expected device_count to be 5, got: %v", val)
	}

	// 3. GroupWithDeviceCount with 0 devices serializes device_count: 0
	groupWithZero := models.GroupWithDeviceCount{
		Group:       baseGroup,
		DeviceCount: 0,
	}
	zeroBytes, err := json.Marshal(groupWithZero)
	if err != nil {
		t.Fatalf("failed to marshal GroupWithDeviceCount: %v", err)
	}
	var zeroMap map[string]any
	if err := json.Unmarshal(zeroBytes, &zeroMap); err != nil {
		t.Fatalf("failed to unmarshal zeroMap: %v", err)
	}
	if val, ok := zeroMap["device_count"]; !ok || val != float64(0) {
		t.Errorf("expected device_count: 0, got: %v", val)
	}

	// 4. GroupWriteResponse must NOT contain device_count
	writeResp := models.GroupWriteResponse{
		Group:     baseGroup,
		ConfigRaw: nil,
	}
	writeRespBytes, err := json.Marshal(writeResp)
	if err != nil {
		t.Fatalf("failed to marshal GroupWriteResponse: %v", err)
	}
	var writeRespMap map[string]any
	if err := json.Unmarshal(writeRespBytes, &writeRespMap); err != nil {
		t.Fatalf("failed to unmarshal GroupWriteResponse map: %v", err)
	}
	if _, exists := writeRespMap["device_count"]; exists {
		t.Errorf("GroupWriteResponse must NOT contain device_count, got: %v", writeRespMap["device_count"])
	}
}

func TestLinkGroupsToScheduleConcurrentConflictRollbackAndRetry(t *testing.T) {
	if os.Getenv("STORAGE_TYPE_POSTGRESQL_PORT") == "" && os.Getenv("STORAGE_TYPE_POSTGRESQL_HOST") == "" {
		// Still try connecting using defaults if available, skip if DB is unreachable
	}
	_ = os.Setenv("DISCOVERY_TOPIC", "service_events")
	_ = os.Setenv("SERVICE_TYPE", "mango-parental-control")
	_ = os.Setenv("SYSTEM_URI_PRIVATE", "https://localhost:17008")
	_ = os.Setenv("SYSTEM_URI_PUBLIC", "https://localhost:16008")
	_ = os.Setenv("SERVICE_NAME", "mango-parental-control")
	_ = os.Setenv("SERVICE_VERSION", "dev")

	cfg, err := config.Load()
	if err != nil {
		t.Skipf("skipping test; failed to load config: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
	dbConn, err := db.Connect(context.Background(), cfg.Database, logger)
	if err != nil {
		t.Skipf("skipping test; failed to connect to test db: %v", err)
	}
	defer dbConn.Close()

	schemaDir := "../../../db/schema"
	if err := dbConn.RunMigrations(context.Background(), schemaDir); err != nil {
		t.Skipf("skipping test; failed to run migrations: %v", err)
	}

	ctx := context.Background()
	h := NewServiceHandler(dbConn)

	setupFixtures := func(subID, schID, grpA, grpB string) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_schedules (id, subscriber_id, config_index, name, enabled, action_type, target_kind, start_minute, stop_minute, weekdays, created_at, updated_at)
			VALUES ($1, $2, 1, 'Conflict Test Sch', true, 'BLOCK', 'INTERNET', 60, 120, ARRAY[0,1,2,3,4,5,6]::smallint[], now(), now())
		`, schID, subID)
		if err != nil {
			t.Fatalf("failed to insert schedule: %v", err)
		}
		for idx, gid := range []string{grpA, grpB} {
			_, err := dbConn.Pool.Exec(ctx, `
				INSERT INTO pc_groups (id, subscriber_id, config_index, name, created_at, updated_at)
				VALUES ($1, $2, $3, $4, now(), now())
			`, gid, subID, idx+1, "Grp "+gid[:8])
			if err != nil {
				t.Fatalf("failed to insert group: %v", err)
			}
			_, err = dbConn.Pool.Exec(ctx, `
				INSERT INTO pc_group_devices (subscriber_id, group_id, client_mac, created_at, updated_at)
				VALUES ($1, $2, $3::macaddr, now(), now())
			`, subID, gid, "00:11:22:33:99:0"+string(rune('1'+idx)))
			if err != nil {
				t.Fatalf("failed to insert device: %v", err)
			}
		}
	}

	t.Run("ExhaustedConflictRollsBackFreshInsertsAndSkipsPolicyHash", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grpA := uuid.New().String()
		grpB := uuid.New().String()
		setupFixtures(subID, schID, grpA, grpB)

		attempts := 0
		hooks := linkGroupsTestHooks{
			afterExistingLookup: func() {
				attempts++
				// Concurrent session inserts grpA before tx runs INSERT ... ON CONFLICT
				_, err := dbConn.Pool.Exec(ctx, `
					INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
					VALUES ($1, $2, $3, now())
				`, subID, grpA, schID)
				if err != nil {
					t.Fatalf("concurrent insert failed: %v", err)
				}
			},
			fetchUnresolved: func(fCtx context.Context, tx pgx.Tx, sID, scID string, unresolvedIDs []string) (map[string]time.Time, error) {
				// Concurrent unlink removes grpA before the follow-up SELECT runs
				_, err := dbConn.Pool.Exec(fCtx, `
					DELETE FROM pc_group_schedules
					WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3
				`, sID, grpA, scID)
				if err != nil {
					t.Fatalf("concurrent delete failed: %v", err)
				}
				return fetchUnresolvedGroupLinks(fCtx, tx, sID, scID, unresolvedIDs)
			},
		}

		res, err := h.linkGroupsToScheduleWithHooks(ctx, subID, schID, []string{grpB, grpA}, hooks)
		if !errors.Is(err, errConcurrentLinkConflict) {
			t.Fatalf("expected errConcurrentLinkConflict, got err=%v res=%+v", err, res)
		}
		if attempts != maxConcurrentLinkRetries+1 {
			t.Errorf("expected %d attempts, got %d", maxConcurrentLinkRetries+1, attempts)
		}

		// Fresh insert grpB must be rolled back (0 links persisted)
		var linkCount int
		if err := dbConn.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pc_group_schedules WHERE subscriber_id = $1", subID).Scan(&linkCount); err != nil {
			t.Fatalf("failed to count links: %v", err)
		}
		if linkCount != 0 {
			t.Fatalf("expected fresh inserts rolled back (0 rows), got %d", linkCount)
		}

		// pc_policy_state must remain untouched (no hash write / gateway config)
		var stateCount int
		if err := dbConn.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pc_policy_state WHERE subscriber_id = $1", subID).Scan(&stateCount); err != nil {
			t.Fatalf("failed to count policy state: %v", err)
		}
		if stateCount != 0 {
			t.Fatalf("expected pc_policy_state untouched (0 rows), got %d", stateCount)
		}
	})

	t.Run("TransientConflictSucceedsOnRetryWithPreservedOrderAndTimestamps", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grpA := uuid.New().String()
		grpB := uuid.New().String()
		setupFixtures(subID, schID, grpA, grpB)

		attempt := 0
		hooks := linkGroupsTestHooks{
			afterExistingLookup: func() {
				attempt++
				if attempt == 1 {
					_, err := dbConn.Pool.Exec(ctx, `
						INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
						VALUES ($1, $2, $3, now())
					`, subID, grpA, schID)
					if err != nil {
						t.Fatalf("concurrent insert failed: %v", err)
					}
				}
			},
			fetchUnresolved: func(fCtx context.Context, tx pgx.Tx, sID, scID string, unresolvedIDs []string) (map[string]time.Time, error) {
				if attempt == 1 {
					_, err := dbConn.Pool.Exec(fCtx, `
						DELETE FROM pc_group_schedules
						WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3
					`, sID, grpA, scID)
					if err != nil {
						t.Fatalf("concurrent delete failed: %v", err)
					}
				}
				return fetchUnresolvedGroupLinks(fCtx, tx, sID, scID, unresolvedIDs)
			},
		}

		// Request order [grpB, grpA] must be preserved on retry success
		res, err := h.linkGroupsToScheduleWithHooks(ctx, subID, schID, []string{grpB, grpA}, hooks)
		if err != nil {
			t.Fatalf("expected retry to succeed, got err=%v", err)
		}
		if attempt != 2 {
			t.Errorf("expected success on attempt 2, got %d", attempt)
		}
		if len(res.links) != 2 {
			t.Fatalf("expected 2 links, got %d", len(res.links))
		}
		if res.links[0].GroupID != grpB || res.links[1].GroupID != grpA {
			t.Fatalf("expected request order [%s, %s], got [%s, %s]", grpB, grpA, res.links[0].GroupID, res.links[1].GroupID)
		}
		for _, l := range res.links {
			if l.CreatedAt.IsZero() {
				t.Fatalf("expected non-zero CreatedAt for group %s", l.GroupID)
			}
			var dbCreatedAt time.Time
			if err := dbConn.Pool.QueryRow(ctx, `
				SELECT created_at FROM pc_group_schedules
				WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3
			`, subID, l.GroupID, schID).Scan(&dbCreatedAt); err != nil {
				t.Fatalf("failed to read persisted created_at for %s: %v", l.GroupID, err)
			}
			if !l.CreatedAt.Equal(dbCreatedAt) {
				t.Errorf("group %s response CreatedAt (%v) != DB (%v)", l.GroupID, l.CreatedAt, dbCreatedAt)
			}
		}
		if len(res.configRaw) == 0 {
			t.Errorf("expected non-empty config-raw on retry success")
		}
	})
}
