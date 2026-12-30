package routes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/routerarchitects/mango-parental-control/internal/config"
	"github.com/routerarchitects/mango-parental-control/internal/db"
	"github.com/routerarchitects/mango-parental-control/internal/http/middleware"
	"github.com/routerarchitects/mango-parental-control/internal/http/routes"
	"github.com/routerarchitects/mango-parental-control/internal/models"
	"github.com/routerarchitects/ow-common-mods/fiber/middleware/auth"
	subsysteroutes "github.com/routerarchitects/ow-common-mods/fiber/system-routes"
)

type mockPublicValidator struct {
	expectedToken  string
	expectedAPIKey string
}

func (m *mockPublicValidator) ValidateToken(ctx context.Context, token string) error {
	if token == m.expectedToken {
		return nil
	}
	return fmt.Errorf("invalid token")
}

func (m *mockPublicValidator) ValidateAPIKey(ctx context.Context, apiKey string) error {
	if apiKey == m.expectedAPIKey {
		return nil
	}
	return fmt.Errorf("invalid api key")
}

func normalizeMAC(mac string) string {
	return strings.ToUpper(mac)
}

func getGroupDeviceCount(t *testing.T, groups []models.GroupWithDeviceCount, groupID string) int {
	t.Helper()
	for _, g := range groups {
		if g.ID == groupID {
			return g.DeviceCount
		}
	}
	t.Errorf("expected group %s not found", groupID)
	return -1
}

func TestParentalControlAPI(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuthPublic := func(c fiber.Ctx) error {
		return c.Next()
	}
	mockAuthPrivate := func(c fiber.Ctx) error {
		apiKey := c.Get("X-API-KEY")
		internalName := c.Get("X-INTERNAL-NAME")
		if apiKey == "expected-key" && internalName == "test-service" {
			return c.Next()
		}
		return c.SendStatus(http.StatusUnauthorized)
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuthPublic,
		Subsystem:   subsysteroutes.Config{},
	})

	privateApp := fiber.New()
	routes.RegisterPrivate(privateApp, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuthPrivate,
		Subsystem:   subsysteroutes.Config{},
	})

	vars := map[string]string{
		"subID":        uuid.New().String(),
		"macAddress1":  "B4:6A:D4:45:E9:5C",
		"macAddress2":  "1A:F3:33:86:97:0A",
		"apiKey":       "expected-key",
		"internalName": "test-service",
	}

	testCases := []apiTestCase{
		{
			ID:             "TC-LIVEZ-001",
			Desc:           "Liveness probe returns 200 OK",
			Method:         http.MethodGet,
			URL:            "/livez",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-SYS-GET-001",
			Desc:           "Retrieve System Diagnostics - Missing Auth Header",
			Method:         http.MethodGet,
			URL:            "/api/v1/system?command=info",
			ExpectedStatus: http.StatusUnauthorized,
			App:            privateApp,
		},
		{
			ID:     "TC-SYS-GET-002",
			Desc:   "Retrieve System Diagnostics - Valid Auth Header",
			Method: http.MethodGet,
			URL:    "/api/v1/system?command=info",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:     "TC-SYS-POST-001",
			Desc:   "Set log level successfully for a subsystem",
			Method: http.MethodPost,
			URL:    "/api/v1/system",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			RequestBody:    `{"command":"setloglevel","subsystems":[{"tag":"http","value":"debug"}]}`,
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:             "TC-SYS-PUBLIC-GET-001",
			Desc:           "System diagnostics GET on public app is successful",
			Method:         http.MethodGet,
			URL:            "/api/v1/system?command=info",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-SYS-PUBLIC-POST-001",
			Desc:           "System diagnostics POST on public app is successful",
			Method:         http.MethodPost,
			URL:            "/api/v1/system",
			RequestBody:    `{"command":"setloglevel","subsystems":[{"tag":"http","value":"debug"}]}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-CREATE-GROUP-001",
			Desc:           "Create group successfully",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Kids Home Group","description":"Devices used by children at home"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err == nil {
					vars["groupID1"] = created.ID
				}
			},
		},
		{
			ID:             "TC-CREATE-GROUP-002",
			Desc:           "Create group with duplicate name under same subscriber",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Kids Home Group"}`,
			ExpectedStatus: http.StatusConflict,
		},
		{
			ID:             "TC-CREATE-GROUP-003-SETUP",
			Desc:           "Create secondary group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Secondary Group"}`,
			ExpectedStatus: http.StatusOK,
			Setup: func(t *testing.T, vars map[string]string) {
				os.Setenv("PC_MAX_GROUPS_LIMIT", "2")
			},
		},
		{
			ID:             "TC-CREATE-GROUP-003",
			Desc:           "Exceeding maximum limit of groups per subscriber",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Third Group"}`,
			ExpectedStatus: http.StatusConflict,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				os.Unsetenv("PC_MAX_GROUPS_LIMIT")
				_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_groups WHERE name = 'Secondary Group'")
			},
		},
		{
			ID:             "TC-GET-GROUP-001",
			Desc:           "Get group details successfully - verify no device_count",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var raw map[string]any
				if err := json.Unmarshal(body, &raw); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				if _, ok := raw["device_count"]; ok {
					t.Errorf("GET /groups/{id} must not contain device_count, got: %v", raw["device_count"])
				}
			},
		},
		{
			ID:     "TC-GET-GROUP-PRIVATE-001",
			Desc:   "Get group details successfully on private router with auth",
			Method: http.MethodGet,
			URL:    "/api/v1/subscribers/{subID}/groups/{groupID1}",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:     "TC-GET-GROUP-PRIVATE-002",
			Desc:   "Get group details on private router fails with missing/invalid auth",
			Method: http.MethodGet,
			URL:    "/api/v1/subscribers/{subID}/groups/{groupID1}",
			Headers: map[string]string{
				"X-API-KEY":       "invalid-key",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusUnauthorized,
			App:            privateApp,
		},
		{
			ID:             "TC-UPDATE-GROUP-001",
			Desc:           "Update group name successfully",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}",
			RequestBody:    `{"name":"Kids Main Group","description":"Updated kids devices list"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-ADD-DEVICE-001",
			Desc:           "Add device successfully",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-LIST-GROUPS-002",
			Desc:           "List groups returns device_count: 1 after adding 1 device",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupID1"]); count != 1 {
					t.Errorf("expected group %s device_count 1, got %d", vars["groupID1"], count)
				}
			},
		},
		{
			ID:             "TC-CREATE-SCH-001",
			Desc:           "Create schedule successfully",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Sleep Time Rules","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":360,"weekdays":[0,1,2,3,4,5,6]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err == nil {
					vars["schID1"] = created.ID
				}
			},
		},
		{
			ID:             "TC-LINK-SCH-001",
			Desc:           "Link schedule to group successfully - updates config-raw",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"schedule_id":"{schID1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// ── Private router smoke checks: one endpoint per API family ────────────
		// These verify that all routes registered via the shared registerAPIRoutes()
		// helper are reachable on the private router, not just the groups family.
		{
			ID:     "TC-PRIVATE-SMOKE-DEVICES-001",
			Desc:   "Devices API is reachable on private router with valid internal auth",
			Method: http.MethodGet,
			URL:    "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:     "TC-PRIVATE-SMOKE-SCHEDULES-001",
			Desc:   "Schedules API is reachable on private router with valid internal auth",
			Method: http.MethodGet,
			URL:    "/api/v1/subscribers/{subID}/schedules",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:     "TC-PRIVATE-SMOKE-GROUP-SCHEDULES-001",
			Desc:   "Group-schedules API is reachable on private router with valid internal auth",
			Method: http.MethodGet,
			URL:    "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			Headers: map[string]string{
				"X-API-KEY":       "{apiKey}",
				"X-INTERNAL-NAME": "{internalName}",
			},
			ExpectedStatus: http.StatusOK,
			App:            privateApp,
		},
		{
			ID:             "TC-ADD-DEVICE-002",
			Desc:           "Add second device successfully - updates config-raw with sorted MACs",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-REMOVE-DEVICE-002",
			Desc:           "Remove device successfully - updates config-raw",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices/{macAddress1}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-UNLINK-SCH-001",
			Desc:           "Unlink schedule successfully - returns empty config-raw",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules/{schID1}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-CREATE-GROUP-004",
			Desc:           "Missing required field name",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"description":"Missing name"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-GET-GROUP-002",
			Desc:           "Group ID does not exist",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups/{nonExistentGroupID}",
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentGroupID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-UPDATE-GROUP-004-SETUP",
			Desc:           "Create conflict group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Conflict Group"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(body, &created)
				vars["otherGroupID"] = created.ID
			},
		},
		{
			ID:             "TC-UPDATE-GROUP-004",
			Desc:           "Update with a name already used by another group",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}",
			RequestBody:    `{"name":"Conflict Group","description":"Update conflict"}`,
			ExpectedStatus: http.StatusConflict,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_groups WHERE id = $1", vars["otherGroupID"])
			},
		},
		{
			ID:             "TC-DELETE-GROUP-004",
			Desc:           "Group ID does not exist",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{nonExistentGroupID}",
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentGroupID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-ADD-DEVICE-004-SETUP1",
			Desc:           "Create other group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Other Group"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(body, &created)
				vars["otherGroupID"] = created.ID
			},
		},
		{
			ID:             "TC-ADD-DEVICE-004-SETUP2",
			Desc:           "Add macAddress2 to groupID1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-ADD-DEVICE-004",
			Desc:           "Add device already assigned to a different group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{otherGroupID}/devices",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusConflict,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_groups WHERE id = $1", vars["otherGroupID"])
			},
		},
		{
			ID:             "TC-ADD-DEVICE-006",
			Desc:           "Invalid MAC address format in request body",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"invalid-mac-address"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-GET-DEVICE-002",
			Desc:           "Device is not assigned to this group",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices/FF:FF:FF:FF:FF:FF",
			ExpectedStatus: http.StatusNotFound,
		},
		{
			ID:             "TC-REMOVE-DEVICE-004",
			Desc:           "Device is not assigned to this group",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices/FF:FF:FF:FF:FF:FF",
			ExpectedStatus: http.StatusNotFound,
		},
		{
			ID:             "TC-CREATE-SCH-003",
			Desc:           "Create schedule with duplicate name under same subscriber",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Sleep Time Rules","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":360,"weekdays":[0]}`,
			ExpectedStatus: http.StatusConflict,
		},
		{
			ID:             "TC-CREATE-SCH-005",
			Desc:           "Target value provided when target_kind is INTERNET",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Internet With Value","action_type":"BLOCK","target_kind":"INTERNET","target_value":"youtube","start_minute":120,"stop_minute":240,"weekdays":[0]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-006",
			Desc:           "Target value missing or empty when target_kind is APP",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"App Missing Value","action_type":"BLOCK","target_kind":"APP","target_value":null,"start_minute":120,"stop_minute":240,"weekdays":[0]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-006-INVALID-APP",
			Desc:           "Target value is not YOUTUBE when target_kind is APP",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"App Invalid Value","action_type":"BLOCK","target_kind":"APP","target_value":"netflix","start_minute":120,"stop_minute":240,"weekdays":[0]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-006-VALID-APP",
			Desc:           "Target value is YouTube (case-insensitive) when target_kind is APP",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"App Valid YouTube","action_type":"BLOCK","target_kind":"APP","target_value":"YouTube","start_minute":120,"stop_minute":240,"weekdays":[0]}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-CREATE-SCH-007",
			Desc:           "Start minute equals stop minute",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Equal Minutes","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":120,"stop_minute":120,"weekdays":[0]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-008",
			Desc:           "Minutes out of range - not 0-1439",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Invalid Minutes","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1440,"stop_minute":360,"weekdays":[0]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-009",
			Desc:           "Weekdays array contains invalid integers",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Invalid Weekdays","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":120,"stop_minute":360,"weekdays":[0,7]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-009-DUP",
			Desc:           "Weekdays array contains duplicates",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Duplicate Weekdays","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":120,"stop_minute":360,"weekdays":[1,1]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-GET-SCH-002",
			Desc:           "Schedule ID does not exist",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/schedules/{nonExistentSchID}",
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentSchID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-DELETE-SCH-004",
			Desc:           "Schedule ID does not exist",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/schedules/{nonExistentSchID}",
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentSchID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-LINK-SCH-004",
			Desc:           "Group ID does not exist",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{nonExistentGroupID}/schedules",
			RequestBody:    `{"schedule_id":"{schID1}"}`,
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentGroupID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-LINK-SCH-005",
			Desc:           "Schedule ID does not exist",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"schedule_id":"{nonExistentSchID}"}`,
			ExpectedStatus: http.StatusNotFound,
			Setup: func(t *testing.T, vars map[string]string) {
				vars["nonExistentSchID"] = uuid.New().String()
			},
		},
		{
			ID:             "TC-GET-LINK-002",
			Desc:           "Link does not exist",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules/{schID1}",
			ExpectedStatus: http.StatusNotFound,
		},
		{
			ID:             "TC-UNLINK-SCH-004",
			Desc:           "Link does not exist",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules/{schID1}",
			ExpectedStatus: http.StatusNotFound,
		},
		{
			ID:             "TC-REPLACE-SCH-MISSING-IDS",
			Desc:           "Replace schedules - missing schedule_ids",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"different_key":["some-uuid"]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-GROUP-UNKNOWN-FIELD",
			Desc:           "Create group - unknown field rejection",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Invalid Group","extra_field":"some-value"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-ADD-DEVICE-UNKNOWN-FIELD",
			Desc:           "Add device - unknown field rejection",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"00:11:22:33:44:55","unknown_field":true}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-ADD-DEVICE-V1-REJECT-BULK",
			Desc:           "v1 endpoint rejects client_macs array field",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["00:11:22:33:44:55"]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-REPLACE-SCH-UNKNOWN-FIELD",
			Desc:           "Replace schedules - unknown field rejection",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"schedule_ids":[],"unknown_field":true}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-UNKNOWN-FIELD",
			Desc:           "Create schedule - unknown field rejection",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Invalid Schedule","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":360,"weekdays":[0],"unknown_field":123}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-UPDATE-GROUP-UNKNOWN-FIELD",
			Desc:           "Update group - unknown field rejection",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}",
			RequestBody:    `{"name":"Kids Home Group Updated","unknown_field":true}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-LINK-SCH-UNKNOWN-FIELD",
			Desc:           "Link schedule - unknown field rejection",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"schedule_id":"{schID1}","unknown_field":true}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-UPDATE-SCH-UNKNOWN-FIELD",
			Desc:           "Update schedule - unknown field rejection",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/schedules/{schID1}",
			RequestBody:    `{"name":"Sleep Time Rules","enabled":false,"action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":360,"weekdays":[0],"unknown_field":123}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-CREATE-SCH-INTERNET-OMITTED",
			Desc:           "Create INTERNET schedule with target_value omitted entirely",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Internet Omitted TargetValue","action_type":"BLOCK","target_kind":"INTERNET","start_minute":1260,"stop_minute":360,"weekdays":[0,1,2,3,4,5,6]}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-SCH-NOOP-RESPONSE-SHAPE",
			Desc:           "Response-shape test: config-raw is present as null for no-op write",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"No-Op Shape Test","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":100,"stop_minute":200,"weekdays":[0]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var rawMap map[string]any
				if err := json.Unmarshal(body, &rawMap); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				val, ok := rawMap["config-raw"]
				if !ok {
					t.Error("expected 'config-raw' key to be present in response JSON, but it was missing")
				}
				if val != nil {
					t.Errorf("expected 'config-raw' to be null for no-op write, got: %v", val)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-001",
			Desc:           "Create permanent client-access block successfully",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resMap map[string]json.RawMessage
				if err := json.Unmarshal(body, &resMap); err != nil {
					t.Fatalf("failed to unmarshal response map: %v", err)
				}
				for _, key := range []string{"start_date", "stop_date", "start_time", "stop_time"} {
					if _, ok := resMap[key]; ok {
						t.Errorf("expected property %q to be omitted in API response for permanent block", key)
					}
				}

				var res struct {
					SubscriberID string     `json:"subscriber_id"`
					ClientMAC    string     `json:"client_mac"`
					CreatedAt    string     `json:"created_at"`
					UpdatedAt    string     `json:"updated_at"`
					ConfigRaw    [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("failed to unmarshal response struct: %v", err)
				}
				if res.SubscriberID != vars["subID"] || res.ClientMAC != normalizeMAC(vars["macAddress1"]) {
					t.Errorf("unexpected subID or mac: got %s, %s", res.SubscriberID, res.ClientMAC)
				}
				if res.CreatedAt == "" || res.UpdatedAt == "" {
					t.Error("expected non-empty created_at and updated_at")
				}

				var startDate, stopDate, startTime, stopTime *string
				var createdAt, updatedAt string
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT start_date::text, stop_date::text, start_time::text, stop_time::text, created_at::text, updated_at::text
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&startDate, &stopDate, &startTime, &stopTime, &createdAt, &updatedAt)
				if err != nil {
					t.Fatalf("failed to query database for permanent row: %v", err)
				}
				if startDate != nil || stopDate != nil || startTime != nil || stopTime != nil {
					t.Error("expected database columns for date/time to be SQL NULL for permanent block")
				}
				vars["permCreatedAt"] = createdAt
				vars["permUpdatedAt"] = updatedAt

				foundRule := false
				macToken := strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				secName := "firewall.pc_client_access_" + macToken
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 && cmd[0] == "set" && cmd[1] == secName {
						foundRule = true
					}
					if len(cmd) >= 2 && strings.HasPrefix(cmd[1], secName+".") {
						field := strings.TrimPrefix(cmd[1], secName+".")
						if field == "start_date" || field == "stop_date" || field == "start_time" || field == "stop_time" {
							t.Errorf("permanent config-raw should not contain boundary field %s", field)
						}
					}
				}
				if !foundRule {
					t.Errorf("expected config-raw to contain section %s", secName)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-002",
			Desc:           "Subsequent permanent block request updates existing permanent block row in place",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var res struct {
					SubscriberID string `json:"subscriber_id"`
					ClientMAC    string `json:"client_mac"`
					CreatedAt    string `json:"created_at"`
					UpdatedAt    string `json:"updated_at"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				var count int
				var startDate, stopDate, startTime, stopTime *string
				var createdAt, updatedAt string
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT COUNT(*), MAX(start_date::text), MAX(stop_date::text), MAX(start_time::text), MAX(stop_time::text), MAX(created_at::text), MAX(updated_at::text)
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&count, &startDate, &stopDate, &startTime, &stopTime, &createdAt, &updatedAt)
				if err != nil {
					t.Fatalf("failed to query database: %v", err)
				}
				if count != 1 {
					t.Errorf("expected exactly 1 database row, got %d", count)
				}
				if startDate != nil || stopDate != nil || startTime != nil || stopTime != nil {
					t.Error("expected database boundary columns to remain SQL NULL after UPSERT")
				}
				if createdAt != vars["permCreatedAt"] {
					t.Errorf("expected created_at to remain unchanged: got %s (orig %s)", createdAt, vars["permCreatedAt"])
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-003",
			Desc:           "Timed block request for existing permanent block updates row in place to timed block",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"07:30:00","stop_time":"08:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var res struct {
					StartDate *string    `json:"start_date"`
					StopDate  *string    `json:"stop_date"`
					StartTime *string    `json:"start_time"`
					StopTime  *string    `json:"stop_time"`
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				var count int
				var startDate, stopDate, startTime, stopTime *string
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT COUNT(*), MAX(start_date::text), MAX(stop_date::text), MAX(start_time::text), MAX(stop_time::text)
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&count, &startDate, &stopDate, &startTime, &stopTime)
				if err != nil {
					t.Fatalf("failed to query database: %v", err)
				}
				if count != 1 {
					t.Errorf("expected exactly 1 database row, got %d", count)
				}
				if startDate == nil || *startDate != "2036-07-08" || startTime == nil || *startTime != "07:30:00" {
					t.Errorf("expected updated boundary columns in DB after UPSERT, got start_date=%v start_time=%v", startDate, startTime)
				}
				macToken := strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				secName := "firewall.pc_client_access_" + macToken
				hasStartDate, hasStopDate, hasStartTime, hasStopTime := false, false, false, false
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 {
						if cmd[1] == secName+".start_date" {
							hasStartDate = true
						}
						if cmd[1] == secName+".stop_date" {
							hasStopDate = true
						}
						if cmd[1] == secName+".start_time" {
							hasStartTime = true
						}
						if cmd[1] == secName+".stop_time" {
							hasStopTime = true
						}
					}
				}
				if !hasStartDate || !hasStopDate || !hasStartTime || !hasStopTime {
					t.Errorf("expected all 4 boundary commands in config-raw after permanent -> timed transition, got flags: %v %v %v %v", hasStartDate, hasStopDate, hasStartTime, hasStopTime)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-001",
			Desc:           "Delete permanent block rule successfully",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var res map[string]json.RawMessage
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				if string(res["config-raw"]) != "[]" {
					t.Errorf("expected empty config-raw [], got: %s", string(res["config-raw"]))
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-004",
			Desc:           "Create timed pause-state successfully",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"07:30:00","stop_time":"08:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var res struct {
					StartDate *string    `json:"start_date"`
					StopDate  *string    `json:"stop_date"`
					StartTime *string    `json:"start_time"`
					StopTime  *string    `json:"stop_time"`
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				if res.StartDate == nil || res.StopDate == nil || res.StartTime == nil || res.StopTime == nil {
					t.Error("expected non-nil boundary fields in timed block response")
				}
				macToken := strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				secName := "firewall.pc_client_access_" + macToken
				hasStartDate, hasStopDate, hasStartTime, hasStopTime := false, false, false, false
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 {
						if cmd[1] == secName+".start_date" {
							hasStartDate = true
						}
						if cmd[1] == secName+".stop_date" {
							hasStopDate = true
						}
						if cmd[1] == secName+".start_time" {
							hasStartTime = true
						}
						if cmd[1] == secName+".stop_time" {
							hasStopTime = true
						}
					}
				}
				if !hasStartDate || !hasStopDate || !hasStartTime || !hasStopTime {
					t.Errorf("expected all 4 boundary commands in config-raw, got flags: %v %v %v %v", hasStartDate, hasStopDate, hasStartTime, hasStopTime)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-005",
			Desc:           "Subsequent timed block request updates existing timed block times in place",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"08:30:00","stop_time":"09:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var count int
				var startTime, stopTime string
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT COUNT(*), start_time::text, stop_time::text
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
					GROUP BY start_time, stop_time
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&count, &startTime, &stopTime)
				if err != nil {
					t.Fatalf("failed to query database: %v", err)
				}
				if count != 1 {
					t.Errorf("expected exactly 1 database row, got %d", count)
				}
				if startTime != "08:30:00" || stopTime != "09:00:00" {
					t.Errorf("expected updated times 08:30:00 - 09:00:00, got %s - %s", startTime, stopTime)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-006",
			Desc:           "Permanent block request for existing timed block updates row in place to permanent block",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var res struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				var count int
				var startDate, stopDate, startTime, stopTime *string
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT COUNT(*), MAX(start_date::text), MAX(stop_date::text), MAX(start_time::text), MAX(stop_time::text)
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&count, &startDate, &stopDate, &startTime, &stopTime)
				if err != nil {
					t.Fatalf("failed to query database: %v", err)
				}
				if count != 1 {
					t.Errorf("expected exactly 1 database row, got %d", count)
				}
				if startDate != nil || stopDate != nil || startTime != nil || stopTime != nil {
					t.Errorf("expected boundary columns to reset to SQL NULL for permanent block, got %v %v %v %v", startDate, stopDate, startTime, stopTime)
				}
				foundRule := false
				macToken := strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				secName := "firewall.pc_client_access_" + macToken
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 && cmd[0] == "set" && cmd[1] == secName {
						foundRule = true
					}
					if len(cmd) >= 2 && strings.HasPrefix(cmd[1], secName+".") {
						field := strings.TrimPrefix(cmd[1], secName+".")
						if field == "start_date" || field == "stop_date" || field == "start_time" || field == "stop_time" {
							t.Errorf("config-raw after timed -> permanent transition should not contain boundary field %s", field)
						}
					}
				}
				if !foundRule {
					t.Errorf("expected config-raw to contain section %s after timed -> permanent transition", secName)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-007",
			Desc:           "Simultaneous permanent and timed client-access rules for different MACs",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var count int
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT COUNT(*) FROM pc_client_access WHERE subscriber_id = $1
				`, vars["subID"]).Scan(&count)
				if err != nil {
					t.Fatalf("failed to count client-access rows: %v", err)
				}
				if count != 2 {
					t.Errorf("expected 2 active client-access rows in DB, got %d", count)
				}
				var res struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				hasTimed, hasPerm := false, false
				secTimed := "firewall.pc_client_access_" + strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				secPerm := "firewall.pc_client_access_" + strings.ReplaceAll(normalizeMAC(vars["macAddress2"]), ":", "_")
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 {
						if cmd[1] == secTimed {
							hasTimed = true
						}
						if cmd[1] == secPerm {
							hasPerm = true
						}
					}
				}
				if !hasTimed || !hasPerm {
					t.Errorf("expected config-raw to contain both timed (%v) and permanent (%v) sections", hasTimed, hasPerm)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-002",
			Desc:           "Delete timed block rule successfully",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-003",
			Desc:           "Delete permanent block rule successfully",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress2}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-008",
			Desc:           "Only start_date present returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-009",
			Desc:           "Two boundary fields present returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-010",
			Desc:           "Three boundary fields present returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"07:30:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-011",
			Desc:           "All four boundary keys present with null values returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":null,"stop_date":null,"start_time":null,"stop_time":null}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-012",
			Desc:           "One null boundary with other three valid returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"07:30:00","stop_time":null}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-013",
			Desc:           "Empty-string boundary values returns 400",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"","stop_date":"","start_time":"","stop_time":""}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-014",
			Desc:           "Missing required field in request body",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":""}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-015",
			Desc:           "Invalid MAC address format",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"invalid-mac"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-016",
			Desc:           "Invalid date format in enforcement window",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"08-07-2036","stop_date":"2036-07-09","start_time":"08:30:00","stop_time":"09:00:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-017",
			Desc:           "Invalid time format in enforcement window",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"8:30","stop_time":"09:00:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-018",
			Desc:           "Caller-derived overflow window (stop_time less than or equal to start_time due to overflow)",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"23:30:00","stop_time":"00:30:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-019",
			Desc:           "Caller-provided quick-block window has invalid time ordering",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-09","start_time":"09:30:00","stop_time":"08:30:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-020",
			Desc:           "Already-expired timed request is rejected with 400 Bad Request",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2010-01-01","stop_date":"2010-01-02","start_time":"00:00:00","stop_time":"01:00:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-021-SETUP",
			Desc:           "Insert expired timed row and permanent row manually to test cleanup",
			Method:         http.MethodGet,
			URL:            "/livez",
			ExpectedStatus: http.StatusOK,
			Setup: func(t *testing.T, vars map[string]string) {
				_, err := dbConn.Pool.Exec(context.Background(), `
					INSERT INTO pc_client_access (subscriber_id, client_mac, start_date, stop_date, start_time, stop_time, created_at, updated_at)
					VALUES ($1, '00:11:22:33:44:55', '2010-01-01', '2010-01-02', '00:00:00', '01:00:00', NOW(), NOW()),
					       ($1, '00:11:22:33:44:66', NULL, NULL, NULL, NULL, NOW(), NOW())
				`, vars["subID"])
				if err != nil {
					t.Fatalf("failed to insert test client access rows: %v", err)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-021",
			Desc:           "New pause request cleans expired timed rows while preserving permanent rows",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var expiredExists, permExists bool
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:55')
				`, vars["subID"]).Scan(&expiredExists)
				if err != nil {
					t.Fatalf("db error: %v", err)
				}
				if expiredExists {
					t.Error("expected expired client-access row to be cleaned up/deleted")
				}

				err = dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:66')
				`, vars["subID"]).Scan(&permExists)
				if err != nil {
					t.Fatalf("db error: %v", err)
				}
				if !permExists {
					t.Error("expected permanent client-access row to be preserved during cleanup")
				}

				var res struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				hasPermRule := false
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 2 && cmd[1] == "firewall.pc_client_access_00_11_22_33_44_66" {
						hasPermRule = true
					}
				}
				if !hasPermRule {
					t.Error("expected rendered config-raw to preserve permanent rule 00:11:22:33:44:66")
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-004",
			Desc:           "Remove existing pause-state successfully while other active pause-state rows remain",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress2}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var exists bool
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:66')
				`, vars["subID"]).Scan(&exists)
				if err != nil {
					t.Fatalf("db error: %v", err)
				}
				if !exists {
					t.Error("expected permanent client-access row 00:11:22:33:44:66 to remain")
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-021-TEARDOWN",
			Desc:           "Clean up manual permanent row 00:11:22:33:44:66",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/00:11:22:33:44:66",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-022",
			Desc:           "Same-date window (start_date equals stop_date) is rejected",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-08","start_time":"07:30:00","stop_time":"08:00:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-023",
			Desc:           "Stop date not equal to the next calendar date after start_date is rejected",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08","stop_date":"2036-07-10","start_time":"07:30:00","stop_time":"08:00:00"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-024-SETUP",
			Desc:           "Link active schedule to subscriber to set up overlapping block",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Overlap Group"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(body, &created)
				vars["overlapGroupID"] = created.ID
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-024-SETUP2",
			Desc:           "Add device to overlap group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{overlapGroupID}/devices",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-024-SETUP3",
			Desc:           "Link schedule to overlap group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{overlapGroupID}/schedules",
			RequestBody:    `{"schedule_id":"{schID1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-024",
			Desc:           "Pause client permanently when already covered by active group/schedule policy",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var responseData struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &responseData); err != nil || len(responseData.ConfigRaw) < 4 {
					t.Errorf("expected merged config-raw containing multiple policies, got: %v", err)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-005",
			Desc:           "Unpause client-access state for client still covered by active group/schedule policy",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var responseData struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &responseData); err != nil || len(responseData.ConfigRaw) == 0 {
					t.Errorf("expected schedule-based config-raw rules to remain, got: %v", err)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-005-TEARDOWN",
			Desc:           "Clean up overlap group to test empty config-raw",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{overlapGroupID}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-006-SETUP",
			Desc:           "Add permanent pause-state again to prepare for final policy delete",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-006",
			Desc:           "Remove existing pause-state when it is the final active parental-control policy across both client-access and group/schedule models",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var responseData map[string]json.RawMessage
				if err := json.Unmarshal(body, &responseData); err != nil {
					t.Fatalf("failed to parse response: %v", err)
				}
				raw, ok := responseData["config-raw"]
				if !ok {
					t.Error("expected 'config-raw' key in response, but it was missing")
					return
				}
				if string(raw) != "[]" {
					t.Errorf("expected empty config-raw array [], got: %s", string(raw))
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-007",
			Desc:           "Remove pause-state when target client is already absent",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var rawMap map[string]any
				if err := json.Unmarshal(body, &rawMap); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				val, ok := rawMap["config-raw"]
				if !ok {
					t.Error("expected 'config-raw' key to be present in response JSON, but it was missing")
				}
				if val != nil {
					t.Errorf("expected 'config-raw' to be null for no-op unpause, got: %v", val)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-004-SETUP",
			Desc:           "Insert expired client-access row manually to test cleanup on delete",
			Method:         http.MethodGet,
			URL:            "/livez",
			ExpectedStatus: http.StatusOK,
			Setup: func(t *testing.T, vars map[string]string) {
				_, err := dbConn.Pool.Exec(context.Background(), `
					INSERT INTO pc_client_access (subscriber_id, client_mac, start_date, stop_date, start_time, stop_time, created_at, updated_at)
					VALUES ($1, '00:11:22:33:44:55', '2010-01-01', '2010-01-02', '00:00:00', '01:00:00', NOW(), NOW())
				`, vars["subID"])
				if err != nil {
					t.Fatalf("failed to insert expired client access: %v", err)
				}
			},
		},
		{
			ID:             "TC-UNPAUSE-CLIENT-004",
			Desc:           "Unpause request also clears expired stored rows before rendering effective snapshot",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var exists bool
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:55')
				`, vars["subID"]).Scan(&exists)
				if err != nil {
					t.Fatalf("db error: %v", err)
				}
				if exists {
					t.Error("expected expired client-access row to be cleaned up/deleted on unpause")
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-001",
			Desc:           "Create two-field ISO overnight timed pause and verify DB timestamps and single-rule config-raw",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08T23:00:00","stop_date":"2036-07-09T01:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resMap map[string]json.RawMessage
				if err := json.Unmarshal(body, &resMap); err != nil {
					t.Fatalf("failed to unmarshal response map: %v", err)
				}
				for _, omittedKey := range []string{"start_time", "stop_time"} {
					if _, ok := resMap[omittedKey]; ok {
						t.Errorf("expected %q to be omitted in two-field ISO response", omittedKey)
					}
				}

				var res struct {
					StartDate *string    `json:"start_date"`
					StopDate  *string    `json:"stop_date"`
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &res); err != nil {
					t.Fatalf("unmarshal error: %v", err)
				}
				if res.StartDate == nil || *res.StartDate != "2036-07-08T23:00:00" || res.StopDate == nil || *res.StopDate != "2036-07-09T01:00:00" {
					t.Errorf("unexpected ISO response boundaries: start=%v stop=%v", res.StartDate, res.StopDate)
				}

				var startDate, stopDate, startTime, stopTime *string
				var startsAt, expiresAt *time.Time
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT start_date, stop_date, start_time, stop_time, starts_at, expires_at
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&startDate, &stopDate, &startTime, &stopTime, &startsAt, &expiresAt)
				if err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				if startTime != nil || stopTime != nil {
					t.Errorf("expected start_time/stop_time SQL NULL for ISO row, got %v / %v", startTime, stopTime)
				}
				wantStart := time.Date(2036, 7, 8, 23, 0, 0, 0, time.UTC)
				wantStop := time.Date(2036, 7, 9, 1, 0, 0, 0, time.UTC)
				if startsAt == nil || expiresAt == nil || !startsAt.Equal(wantStart) || !expiresAt.Equal(wantStop) {
					t.Errorf("expected UTC starts_at=%v expires_at=%v, got %v / %v", wantStart, wantStop, startsAt, expiresAt)
				}

				secName := "firewall.pc_client_access_" + strings.ReplaceAll(normalizeMAC(vars["macAddress1"]), ":", "_")
				ruleCount := 0
				hasStartDate, hasStopDate := false, false
				for _, cmd := range res.ConfigRaw {
					if len(cmd) >= 3 && cmd[0] == "set" && cmd[1] == secName && cmd[2] == "rule" {
						ruleCount++
					}
					if len(cmd) >= 3 && cmd[1] == secName+".start_date" && cmd[2] == "2036-07-08T23:00:00" {
						hasStartDate = true
					}
					if len(cmd) >= 3 && cmd[1] == secName+".stop_date" && cmd[2] == "2036-07-09T01:00:00" {
						hasStopDate = true
					}
					if len(cmd) >= 2 && (cmd[1] == secName+".start_time" || cmd[1] == secName+".stop_time") {
						t.Errorf("unexpected time command %q in single-rule ISO config-raw", cmd[1])
					}
				}
				if ruleCount != 1 || !hasStartDate || !hasStopDate {
					t.Errorf("expected 1 ISO rule with start_date & stop_date, got count=%d start=%v stop=%v", ruleCount, hasStartDate, hasStopDate)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-002",
			Desc:           "Update existing ISO rule to year-rollover ISO window",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-12-31T23:00:00","stop_date":"2037-01-01T01:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var startsAt, expiresAt *time.Time
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT starts_at, expires_at
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&startsAt, &expiresAt)
				if err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				wantStart := time.Date(2036, 12, 31, 23, 0, 0, 0, time.UTC)
				wantStop := time.Date(2037, 1, 1, 1, 0, 0, 0, time.UTC)
				if startsAt == nil || expiresAt == nil || !startsAt.Equal(wantStart) || !expiresAt.Equal(wantStop) {
					t.Errorf("expected year-rollover UTC timestamps %v..%v, got %v..%v", wantStart, wantStop, startsAt, expiresAt)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-003",
			Desc:           "Replace ISO timed rule in place with permanent rule",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var startDate, stopDate, startTime, stopTime *string
				var startsAt, expiresAt *time.Time
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT start_date, stop_date, start_time, stop_time, starts_at, expires_at
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&startDate, &stopDate, &startTime, &stopTime, &startsAt, &expiresAt)
				if err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				if startDate != nil || stopDate != nil || startTime != nil || stopTime != nil || startsAt != nil || expiresAt != nil {
					t.Errorf("expected all 6 columns NULL after ISO -> permanent replacement")
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-004",
			Desc:           "Replace permanent rule in place with max 30-day ISO timed rule",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08T12:00:00","stop_date":"2036-08-07T12:00:00"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var startsAt, expiresAt *time.Time
				err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT starts_at, expires_at
					FROM pc_client_access
					WHERE subscriber_id = $1 AND client_mac = $2
				`, vars["subID"], normalizeMAC(vars["macAddress1"])).Scan(&startsAt, &expiresAt)
				if err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				if startsAt == nil || expiresAt == nil || expiresAt.Sub(*startsAt) != 30*24*time.Hour {
					t.Errorf("expected exact 30-day UTC span in DB, got %v..%v", startsAt, expiresAt)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-005",
			Desc:           "Reject ISO timed window exceeding 30 days",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress1}","start_date":"2036-07-08T12:00:00","stop_date":"2036-08-07T12:00:01"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-006-SETUP",
			Desc:           "Seed expired ISO row and active legacy 4-field row to verify cleanup and coexistence",
			Method:         http.MethodGet,
			URL:            "/livez",
			ExpectedStatus: http.StatusOK,
			Setup: func(t *testing.T, vars map[string]string) {
				_, err := dbConn.Pool.Exec(context.Background(), `
					INSERT INTO pc_client_access (
						subscriber_id, client_mac, start_date, stop_date, start_time, stop_time,
						starts_at, expires_at, created_at, updated_at
					) VALUES
						($1, '00:11:22:33:44:77', '2020-01-01T00:00:00', '2020-01-01T01:00:00', NULL, NULL, '2020-01-01T00:00:00Z', '2020-01-01T01:00:00Z', NOW(), NOW()),
						($1, '00:11:22:33:44:88', '2036-07-08', '2036-07-09', '07:30:00', '08:00:00', NULL, NULL, NOW(), NOW())
				`, vars["subID"])
				if err != nil {
					t.Fatalf("failed to seed ISO/legacy cleanup rows: %v", err)
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-006",
			Desc:           "Cleanup deletes expired ISO row while preserving active ISO and legacy 4-field rows",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/client-access",
			RequestBody:    `{"client_mac":"{macAddress2}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var expiredExists, legacyExists bool
				if err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:77')
				`, vars["subID"]).Scan(&expiredExists); err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				if expiredExists {
					t.Error("expected expired ISO row 00:11:22:33:44:77 to be deleted")
				}

				if err := dbConn.Pool.QueryRow(context.Background(), `
					SELECT EXISTS(SELECT 1 FROM pc_client_access WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:88')
				`, vars["subID"]).Scan(&legacyExists); err != nil {
					t.Fatalf("db query failed: %v", err)
				}
				if !legacyExists {
					t.Error("expected active legacy 4-field row 00:11:22:33:44:88 to be preserved")
				}
			},
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-TEARDOWN-1",
			Desc:           "Clean up ISO test rule for macAddress1",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress1}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-TEARDOWN-2",
			Desc:           "Clean up permanent test rule for macAddress2",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/{macAddress2}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-PAUSE-CLIENT-ISO-TEARDOWN-3",
			Desc:           "Clean up seeded legacy 4-field rule 00:11:22:33:44:88",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/client-access/00:11:22:33:44:88",
			ExpectedStatus: http.StatusOK,
		},
	}

	runTestSuite(t, app, vars, testCases)
}

func TestSubscriberWorkflow(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuth := func(c fiber.Ctx) error {
		return c.Next()
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	vars := map[string]string{
		"subID": "11111111-1111-1111-1111-111111111111",
		"macA":  "B4:6A:D4:45:E9:5C",
	}

	testCases := []apiTestCase{
		{
			ID:             "WF-TC-GET-GROUP-001",
			Desc:           "Open Group Page (Empty)",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subID}/groups",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "WF-TC-CREATE-GROUP-002",
			Desc:           "Create Group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"S-A_Group_kids","description":"Kids devices"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(body, &created)
				vars["groupID"] = created.ID
			},
		},
		{
			ID:             "WF-TC-ADD-DEVICE-003",
			Desc:           "Add Device To Group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID}/devices",
			RequestBody:    `{"client_mac":"{macA}"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "WF-TC-CREATE-SCH-004",
			Desc:           "Create Schedule",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"S-A_Schedule_night_weekday","description":"Weekday night internet block","enabled":true,"action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":540,"weekdays":[1,2,3,4,5]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(body, &created)
				vars["schID"] = created.ID
			},
		},
		{
			ID:             "WF-TC-LINK-SCH-005",
			Desc:           "Link Schedule To Group",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID}/schedules",
			RequestBody:    `{"schedule_id":"{schID}"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var responseData struct {
					ConfigRaw [][]string `json:"config-raw"`
				}
				if err := json.Unmarshal(body, &responseData); err != nil || len(responseData.ConfigRaw) == 0 {
					t.Errorf("expected non-empty config-raw, got error or empty: %v", err)
				}
			},
		},
		{
			ID:             "WF-TC-UPDATE-GROUP-006",
			Desc:           "Rename Group",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID}",
			RequestBody:    `{"name":"S-A_Group_kids_updated","description":"Kids devices"}`,
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "WF-TC-UPDATE-SCH-007",
			Desc:           "Disable Schedule",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subID}/schedules/{schID}",
			RequestBody:    `{"name":"S-A_Schedule_night_weekday","description":"Weekday night internet block","enabled":false,"action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":540,"weekdays":[1,2,3,4,5]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var rawMap map[string]any
				if err := json.Unmarshal(body, &rawMap); err != nil {
					t.Fatalf("failed to unmarshal JSON response body: %v", err)
				}
				val, ok := rawMap["config-raw"]
				if !ok {
					t.Error("expected 'config-raw' key to be present in response JSON, but it was missing")
				} else {
					arr, ok := val.([]any)
					if !ok || len(arr) != 0 {
						t.Errorf("expected empty config-raw [], got: %v", val)
					}
				}
			},
		},
		{
			ID:             "WF-TC-REMOVE-DEVICE-008",
			Desc:           "Remove Device From Group",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID}/devices/{macA}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "WF-TC-DELETE-GROUP-009",
			Desc:           "Delete Group",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID}",
			ExpectedStatus: http.StatusOK,
		},
	}

	runTestSuite(t, app, vars, testCases)
}

func TestPublicSystemRoutesAuth(t *testing.T) {
	app := fiber.New()
	mockVal := &mockPublicValidator{
		expectedToken:  "expected-token",
		expectedAPIKey: "expected-key",
	}
	publicCfg := auth.PublicAuthConfig{
		Validator: mockVal,
	}
	privateCfg := auth.InternalAPIKeyConfig{
		ExpectedAPIKey: "expected-key",
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serviceAuth, err := middleware.NewServiceAuth(logger, true, publicCfg, privateCfg, mockVal)
	if err != nil {
		t.Fatalf("failed to initialize service auth: %v", err)
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          nil,
		AuthHandler: serviceAuth.PublicAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	t.Run("unauthorized access with no credentials -> expect 401 Unauthorized", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/system?command=info", nil)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("Test request failed: %v", err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("Expected 401 Unauthorized, got %d", resp.StatusCode)
		}
	})

	t.Run("authorized bearer token is allowed for public system routes", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/system?command=info", nil)
		req.Header.Set("Authorization", "Bearer expected-token")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("Test request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected 200 OK, got %d", resp.StatusCode)
		}
	})

	t.Run("authorized API key is allowed for public system routes", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/system?command=info", nil)
		req.Header.Set("X-API-KEY", "expected-key")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("Test request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected 200 OK, got %d", resp.StatusCode)
		}
	})
}

func TestGroupDeviceCount(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuth := func(c fiber.Ctx) error {
		return c.Next()
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	subA := uuid.New().String()
	subB := uuid.New().String()
	subEmpty := uuid.New().String()
	macA1 := "00:11:22:33:44:01"
	macA2 := "00:11:22:33:44:02"
	macA3 := "00:11:22:33:44:03"
	macB1 := "00:11:22:33:44:B1"

	vars := map[string]string{
		"subA":     subA,
		"subB":     subB,
		"subEmpty": subEmpty,
		"macA1":    macA1,
		"macA2":    macA2,
		"macA3":    macA3,
		"macB1":    macB1,
	}

	testCases := []apiTestCase{
		// 1. Create Group A1 for Subscriber A -> verify POST /groups response does NOT contain device_count
		{
			ID:             "TC-DEVCNT-001-CREATE-A1",
			Desc:           "Create Group A1 - verify write response has no device_count",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subA}/groups",
			RequestBody:    `{"name":"Group-A1"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var raw map[string]any
				if err := json.Unmarshal(body, &raw); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				if _, ok := raw["device_count"]; ok {
					t.Errorf("POST /groups response must NOT contain device_count, got: %v", raw["device_count"])
				}
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
					t.Fatalf("failed to unmarshal created group ID: %v", err)
				}
				vars["groupA1"] = created.ID
			},
		},
		// 2. Verify GET /groups/{id} does NOT contain device_count
		{
			ID:             "TC-DEVCNT-002-GET-SINGLE-GROUP",
			Desc:           "Get single group - verify response has no device_count",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var raw map[string]any
				if err := json.Unmarshal(body, &raw); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				if _, ok := raw["device_count"]; ok {
					t.Errorf("GET /groups/{id} response must NOT contain device_count, got: %v", raw["device_count"])
				}
			},
		},
		// 3. Verify PUT /groups/{id} does NOT contain device_count
		{
			ID:             "TC-DEVCNT-003-PUT-GROUP",
			Desc:           "Update group - verify response has no device_count",
			Method:         http.MethodPut,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}",
			RequestBody:    `{"name":"Group-A1-Updated"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var raw map[string]any
				if err := json.Unmarshal(body, &raw); err != nil {
					t.Fatalf("failed to unmarshal JSON: %v", err)
				}
				if _, ok := raw["device_count"]; ok {
					t.Errorf("PUT /groups/{id} response must NOT contain device_count, got: %v", raw["device_count"])
				}
			},
		},
		// 4. List groups for Subscriber A -> 0 devices
		{
			ID:             "TC-DEVCNT-004-LIST-ZERO-DEVICES",
			Desc:           "Group with 0 devices returns device_count: 0",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 0 {
					t.Errorf("expected group %s device_count: 0, got %d", vars["groupA1"], count)
				}
			},
		},
		// 5. Add 1st device to Group A1
		{
			ID:             "TC-DEVCNT-005-ADD-FIRST-DEVICE",
			Desc:           "Add first device to Group A1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices",
			RequestBody:    `{"client_mac":"{macA1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// 6. List groups for Subscriber A -> 1 device
		{
			ID:             "TC-DEVCNT-006-LIST-ONE-DEVICE",
			Desc:           "Group with 1 device returns device_count: 1",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 1 {
					t.Errorf("expected group %s device_count: 1, got %d", vars["groupA1"], count)
				}
			},
		},
		// 7. Add 2nd device to Group A1
		{
			ID:             "TC-DEVCNT-007-ADD-SECOND-DEVICE",
			Desc:           "Add second device to Group A1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices",
			RequestBody:    `{"client_mac":"{macA2}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// 8. Add 3rd device to Group A1
		{
			ID:             "TC-DEVCNT-008-ADD-THIRD-DEVICE",
			Desc:           "Add third device to Group A1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices",
			RequestBody:    `{"client_mac":"{macA3}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// 9. List groups for Subscriber A -> 3 devices
		{
			ID:             "TC-DEVCNT-009-LIST-MULTIPLE-DEVICES",
			Desc:           "Group with multiple devices returns device_count: 3",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 3 {
					t.Errorf("expected group %s device_count: 3, got %d", vars["groupA1"], count)
				}
			},
		},
		// 10. Remove 1 device from Group A1 -> decrements to 2
		{
			ID:             "TC-DEVCNT-010-REMOVE-DEVICE",
			Desc:           "Remove device from Group A1",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices/{macA1}",
			ExpectedStatus: http.StatusOK,
		},
		// 11. List groups for Subscriber A -> 2 devices
		{
			ID:             "TC-DEVCNT-011-LIST-AFTER-REMOVAL",
			Desc:           "Removing device decrements device_count to 2",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 2 {
					t.Errorf("expected group %s device_count: 2, got %d", vars["groupA1"], count)
				}
			},
		},
		// 12. Create a second group for Subscriber A (Group A2) with 0 devices to verify LEFT JOIN
		{
			ID:             "TC-DEVCNT-012-CREATE-A2-EMPTY",
			Desc:           "Create Group A2 (empty) for Subscriber A",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subA}/groups",
			RequestBody:    `{"name":"Group-A2-Empty"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
					t.Fatalf("failed to unmarshal group A2 ID: %v", err)
				}
				vars["groupA2"] = created.ID
			},
		},
		// 13. Verify both groups appear: Group A1 has 2, Group A2 has 0 (LEFT JOIN verification)
		{
			ID:             "TC-DEVCNT-013-LIST-LEFT-JOIN-MIXED",
			Desc:           "LEFT JOIN verification: group with devices has 2, group without has 0",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if len(groups) != 2 {
					t.Fatalf("expected 2 groups, got %d", len(groups))
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 2 {
					t.Errorf("expected group %s device_count: 2, got %d", vars["groupA1"], count)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA2"]); count != 0 {
					t.Errorf("expected group %s device_count: 0, got %d", vars["groupA2"], count)
				}
			},
		},
		// 14. Create Group B1 for Subscriber B
		{
			ID:             "TC-DEVCNT-014-CREATE-B1",
			Desc:           "Create Group B1 for Subscriber B",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subB}/groups",
			RequestBody:    `{"name":"Group-B1"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
					t.Fatalf("failed to unmarshal group B1 ID: %v", err)
				}
				vars["groupB1"] = created.ID
			},
		},
		// 15. Add 1 device to Subscriber B's Group B1
		{
			ID:             "TC-DEVCNT-015-ADD-DEV-B1",
			Desc:           "Add device to Subscriber B Group B1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subB}/groups/{groupB1}/devices",
			RequestBody:    `{"client_mac":"{macB1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// 16. Verify Subscriber Isolation:
		// Subscriber A list returns device_count 2 for Group A1 and 0 for Group A2 (never counts B's devices)
		{
			ID:             "TC-DEVCNT-016-ISOLATION-SUBA",
			Desc:           "Subscriber isolation: Subscriber A list unaffected by Subscriber B",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if len(groups) != 2 {
					t.Fatalf("expected 2 groups for subA, got %d", len(groups))
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 2 {
					t.Errorf("expected subA group %s device_count: 2, got %d", vars["groupA1"], count)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA2"]); count != 0 {
					t.Errorf("expected subA group %s device_count: 0, got %d", vars["groupA2"], count)
				}
			},
		},
		// 17. Verify Subscriber Isolation:
		// Subscriber B list returns device_count 1 for Group B1 (never counts A's devices)
		{
			ID:             "TC-DEVCNT-017-ISOLATION-SUBB",
			Desc:           "Subscriber isolation: Subscriber B list returns device_count: 1",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subB}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupB1"]); count != 1 {
					t.Errorf("expected subB group %s device_count: 1, got %d", vars["groupB1"], count)
				}
			},
		},
		// 18. Remove all remaining devices from Group A1 (macA2 and macA3) -> count becomes 0
		{
			ID:             "TC-DEVCNT-018-REMOVE-DEVICE-2",
			Desc:           "Remove second device from Group A1",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices/{macA2}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-DEVCNT-019-REMOVE-DEVICE-3",
			Desc:           "Remove third device from Group A1",
			Method:         http.MethodDelete,
			URL:            "/api/v1/subscribers/{subA}/groups/{groupA1}/devices/{macA3}",
			ExpectedStatus: http.StatusOK,
		},
		{
			ID:             "TC-DEVCNT-020-LIST-ALL-REMOVED",
			Desc:           "Deleting all devices returns device_count: 0",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subA}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if count := getGroupDeviceCount(t, groups, vars["groupA1"]); count != 0 {
					t.Errorf("expected group %s device_count: 0 after all devices removed, got %d", vars["groupA1"], count)
				}
			},
		},
		// 21. Empty subscriber with zero groups returns empty slice [] cleanly (not null)
		{
			ID:             "TC-DEVCNT-021-LIST-EMPTY-SUBSCRIBER",
			Desc:           "Empty subscriber with zero groups returns [] cleanly",
			Method:         http.MethodGet,
			URL:            "/api/v1/subscribers/{subEmpty}/groups",
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var groups []models.GroupWithDeviceCount
				if err := json.Unmarshal(body, &groups); err != nil {
					t.Fatalf("failed to unmarshal groups: %v", err)
				}
				if groups == nil {
					t.Errorf("expected non-nil empty slice [], got nil")
				}
				if len(groups) != 0 {
					t.Errorf("expected 0 groups, got %d", len(groups))
				}
				if strings.TrimSpace(string(body)) != "[]" {
					t.Errorf("expected raw response body '[]', got '%s'", string(body))
				}
			},
		},
	}

	runTestSuite(t, app, vars, testCases)
}

func TestBulkGroupDeviceAssignment(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuth := func(c fiber.Ctx) error {
		return c.Next()
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	subID := uuid.New().String()
	vars := map[string]string{
		"subID": subID,
	}

	defer func() {
		_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_group_schedules WHERE group_id IN (SELECT id FROM pc_groups WHERE subscriber_id = $1)", subID)
		_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_schedules WHERE subscriber_id = $1", subID)
		_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_group_devices WHERE subscriber_id = $1", subID)
		_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_groups WHERE subscriber_id = $1", subID)
		_, _ = dbConn.Pool.Exec(context.Background(), "DELETE FROM pc_policy_state WHERE subscriber_id = $1", subID)
	}()

	macs101 := make([]string, 101)
	for i := 0; i < 101; i++ {
		macs101[i] = fmt.Sprintf("02:00:10:00:%02X:%02X", i/256, i%256)
	}
	body101Bytes, err := json.Marshal(map[string]any{"client_macs": macs101})
	if err != nil {
		t.Fatalf("failed to marshal 101 macs: %v", err)
	}
	body101 := string(body101Bytes)

	macs100 := make([]string, 100)
	for i := 0; i < 100; i++ {
		macs100[i] = fmt.Sprintf("02:00:20:00:%02X:%02X", i/256, i%256)
	}
	body100Bytes, err := json.Marshal(map[string]any{"client_macs": macs100})
	if err != nil {
		t.Fatalf("failed to marshal 100 macs: %v", err)
	}
	body100 := string(body100Bytes)

	testCases := []apiTestCase{
		// Setup: Create Group 1
		{
			ID:             "TC-BULK-DEV-000-SETUP-GRP1",
			Desc:           "Create Group 1 for bulk device testing",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Bulk Test Group 1"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil {
					t.Fatalf("failed to parse group response: %v", err)
				}
				vars["groupID1"] = created.ID
			},
		},
		// Setup: Create Group 2
		{
			ID:             "TC-BULK-DEV-000-SETUP-GRP2",
			Desc:           "Create Group 2 for conflict testing",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Bulk Test Group 2"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil {
					t.Fatalf("failed to parse group response: %v", err)
				}
				vars["groupID2"] = created.ID
			},
		},
		// Setup: Create Schedule and link to Group 1 so firewall rules can be generated
		{
			ID:             "TC-BULK-DEV-000-SETUP-SCH1",
			Desc:           "Create schedule for bulk testing",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/schedules",
			RequestBody:    `{"name":"Bulk Test Schedule","action_type":"BLOCK","target_kind":"INTERNET","target_value":null,"start_minute":1260,"stop_minute":360,"weekdays":[0,1,2,3,4,5,6]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil {
					t.Fatalf("failed to parse schedule response: %v", err)
				}
				vars["schID1"] = created.ID
			},
		},
		// Setup: Link Schedule to Group 1
		{
			ID:             "TC-BULK-DEV-000-SETUP-LINK-SCH",
			Desc:           "Link schedule to Group 1",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/schedules",
			RequestBody:    `{"schedule_id":"{schID1}"}`,
			ExpectedStatus: http.StatusOK,
		},
		// Test 1 — Old field rejected: Verify {"client_mac": "..."} is rejected on v2 endpoint
		{
			ID:             "TC-ADD-DEVICE-REJECT-OLD-FIELD",
			Desc:           "Verify legacy client_mac field is rejected on v2 endpoint",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"00:11:22:33:44:01"}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		// Test 2 — Request validation: empty array, invalid MAC, duplicate MACs after normalization
		{
			ID:             "TC-ADD-DEVICE-EMPTY-MACS",
			Desc:           "Verify empty client_macs array is rejected",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":[]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-ADD-DEVICE-INVALID-MAC",
			Desc:           "Verify invalid MAC in client_macs is rejected",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["invalid-mac"]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		{
			ID:             "TC-ADD-DEVICE-DUPLICATE-MACS",
			Desc:           "Verify duplicate MACs after normalization are rejected",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["00:11:22:33:44:aa","00:11:22:33:44:AA"]}`,
			ExpectedStatus: http.StatusBadRequest,
		},
		// Test 3 — Bulk success: Send multiple previously unassigned MACs
		{
			ID:             "TC-ADD-DEVICES-BULK-SUCCESS",
			Desc:           "Bulk add multiple devices to group successfully",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["02:00:00:00:00:01","02:00:00:00:00:02"]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceBulkWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if len(resp.Devices) != 2 {
					t.Fatalf("expected 2 devices in response, got %d", len(resp.Devices))
				}
				for _, dev := range resp.Devices {
					if dev.SubscriberID != vars["subID"] {
						t.Errorf("expected subscriber %s, got %s", vars["subID"], dev.SubscriberID)
					}
					if dev.GroupID != vars["groupID1"] {
						t.Errorf("expected group %s, got %s", vars["groupID1"], dev.GroupID)
					}
				}
				if len(resp.ConfigRaw) == 0 {
					t.Errorf("expected config-raw commands, got empty")
				}

				// Verify database directly
				var dbCount int
				err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2",
					vars["subID"], vars["groupID1"]).Scan(&dbCount)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices: %v", err)
				}
				if dbCount != 2 {
					t.Errorf("expected 2 devices in DB, found %d", dbCount)
				}

				// Capture effective config-raw and policy_hash as required preconditions
				// to verify they remain identical during subsequent idempotent retry.
				cfgBytes, err := json.Marshal(resp.ConfigRaw)
				if err != nil {
					t.Fatalf("failed to marshal initial config-raw: %v", err)
				}
				vars["initialConfigRaw"] = string(cfgBytes)

				var initialHash string
				if err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT policy_hash FROM pc_policy_state WHERE subscriber_id = $1",
					vars["subID"]).Scan(&initialHash); err != nil {
					t.Fatalf("failed to query initial policy_hash: %v", err)
				}
				if initialHash == "" {
					t.Fatalf("initial policy_hash must not be empty after state-changing assignment")
				}
				vars["initialPolicyHash"] = initialHash
			},
		},
		// Test 4 — Idempotent / mixed assignment:
		// Step 4a: Repeat same request -> no duplicate rows, returns effective config-raw, policy_hash unchanged
		{
			ID:             "TC-ADD-DEVICES-IDEMPOTENT-REPEAT",
			Desc:           "Repeat same bulk request - idempotent, returns effective config-raw and preserves policy_hash",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["02:00:00:00:00:01","02:00:00:00:00:02"]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceBulkWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if len(resp.Devices) != 2 {
					t.Fatalf("expected 2 devices in response, got %d", len(resp.Devices))
				}
				if len(resp.ConfigRaw) == 0 {
					t.Errorf("expected effective config-raw for idempotent request, got empty")
				}

				// Verify DB count still 2
				var dbCount int
				err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2",
					vars["subID"], vars["groupID1"]).Scan(&dbCount)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices: %v", err)
				}
				if dbCount != 2 {
					t.Errorf("expected 2 devices in DB, found %d", dbCount)
				}

				// Verify the returned config-raw exactly matches the effective configuration snapshot
				expectedConfigRaw, ok := vars["initialConfigRaw"]
				if !ok || expectedConfigRaw == "" {
					t.Fatalf("precondition missing: initialConfigRaw not captured")
				}
				idempotentCfgBytes, err := json.Marshal(resp.ConfigRaw)
				if err != nil {
					t.Fatalf("failed to marshal idempotent config-raw: %v", err)
				}
				if string(idempotentCfgBytes) != expectedConfigRaw {
					t.Errorf("expected idempotent config-raw to match initial effective config-raw:\nexpected: %s\ngot: %s", expectedConfigRaw, string(idempotentCfgBytes))
				}

				// Idempotent retries render the current effective configuration but must not
				// create a new policy change or modify the stored policy_hash.
				expectedHash, ok := vars["initialPolicyHash"]
				if !ok || expectedHash == "" {
					t.Fatalf("precondition missing: initialPolicyHash not captured")
				}
				var currentHash string
				err = dbConn.Pool.QueryRow(context.Background(),
					"SELECT policy_hash FROM pc_policy_state WHERE subscriber_id = $1",
					vars["subID"]).Scan(&currentHash)
				if err != nil {
					t.Fatalf("failed to query pc_policy_state after idempotent request: %v", err)
				}
				if currentHash != expectedHash {
					t.Errorf("expected policy_hash to remain unchanged (%s), but got %s", expectedHash, currentHash)
				}
			},
		},
		// Step 4b: Mixed request containing already-assigned and new device
		{
			ID:             "TC-ADD-DEVICES-MIXED-ASSIGNMENT",
			Desc:           "Mixed bulk request with existing and new device",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["02:00:00:00:00:01","02:00:00:00:00:03"]}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceBulkWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if len(resp.Devices) != 2 {
					t.Fatalf("expected 2 devices in response, got %d", len(resp.Devices))
				}
				if len(resp.ConfigRaw) == 0 {
					t.Errorf("expected config-raw commands for mixed request with new device, got none")
				}

				// Verify DB count is now 3
				var dbCount int
				err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2",
					vars["subID"], vars["groupID1"]).Scan(&dbCount)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices: %v", err)
				}
				if dbCount != 3 {
					t.Errorf("expected 3 devices in DB, found %d", dbCount)
				}
			},
		},
		// Test 5 — Bulk conflict and rollback:
		// Step 5a: Setup device MAC-2 in groupID2
		{
			ID:             "TC-ADD-DEVICES-CONFLICT-SETUP",
			Desc:           "Assign MAC-2 to groupID2",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID2}/devices",
			RequestBody:    `{"client_macs":["02:00:00:00:00:20"]}`,
			ExpectedStatus: http.StatusOK,
		},
		// Step 5b: Submit MAC-1 (unassigned), MAC-2 (in groupID2), MAC-3 (unassigned) to groupID1
		{
			ID:             "TC-ADD-DEVICES-BULK-ROLLBACK",
			Desc:           "Bulk conflict rolls back entire transaction",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_macs":["02:00:00:00:00:10","02:00:00:00:00:20","02:00:00:00:00:30"]}`,
			ExpectedStatus: http.StatusConflict,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var errResp models.ErrorResponse
				if err := json.Unmarshal(body, &errResp); err != nil {
					t.Fatalf("failed to unmarshal error response: %v", err)
				}
				if errResp.Error.Code != "device_already_assigned" {
					t.Errorf("expected error code device_already_assigned, got %s", errResp.Error.Code)
				}

				// Verify MAC-1 (02:00:00:00:00:10) was NOT inserted
				var count1 int
				err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND client_mac = $2",
					vars["subID"], "02:00:00:00:00:10").Scan(&count1)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices for mac1: %v", err)
				}
				if count1 != 0 {
					t.Errorf("expected MAC-1 not to be inserted, found %d rows", count1)
				}

				// Verify MAC-3 (02:00:00:00:00:30) was NOT inserted
				var count3 int
				err = dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND client_mac = $2",
					vars["subID"], "02:00:00:00:00:30").Scan(&count3)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices for mac3: %v", err)
				}
				if count3 != 0 {
					t.Errorf("expected MAC-3 not to be inserted, found %d rows", count3)
				}

				// Verify MAC-2 (02:00:00:00:00:20) is still only in groupID2
				var grpID string
				err = dbConn.Pool.QueryRow(context.Background(),
					"SELECT group_id FROM pc_group_devices WHERE subscriber_id = $1 AND client_mac = $2",
					vars["subID"], "02:00:00:00:00:20").Scan(&grpID)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices for mac2: %v", err)
				}
				if grpID != vars["groupID2"] {
					t.Errorf("expected MAC-2 to remain in group %s, got %s", vars["groupID2"], grpID)
				}
			},
		},
		// Test 6 — Maximum bulk request size (100 devices per request):
		// Step 6a: Create Group 3 for device limit testing
		{
			ID:             "TC-BULK-DEV-000-SETUP-GRP3",
			Desc:           "Create Group 3 for device limit testing",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups",
			RequestBody:    `{"name":"Bulk Test Group 3"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var created struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &created); err != nil {
					t.Fatalf("failed to parse group response: %v", err)
				}
				vars["groupID3"] = created.ID
			},
		},
		// Step 6b: Exceeds limit (101 MACs) -> 400 Bad Request
		{
			ID:             "TC-ADD-DEVICES-EXCEEDS-MAX-LIMIT",
			Desc:           "Verify client_macs exceeding 100 devices is rejected with 400 Bad Request",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID3}/devices",
			RequestBody:    body101,
			ExpectedStatus: http.StatusBadRequest,
		},
		// Step 6c: Exactly at limit (100 MACs) -> 200 OK, 100 devices in response and DB
		{
			ID:             "TC-ADD-DEVICES-MAX-LIMIT-BOUNDARY",
			Desc:           "Bulk add exactly 100 devices (maximum allowed per bulk request) successfully",
			Method:         http.MethodPost,
			URL:            "/api/v2/subscribers/{subID}/groups/{groupID3}/devices",
			RequestBody:    body100,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceBulkWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if len(resp.Devices) != 100 {
					t.Fatalf("expected 100 devices in response, got %d", len(resp.Devices))
				}

				// Verify database contains exactly 100 devices for groupID3
				var dbCount int
				err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT COUNT(*) FROM pc_group_devices WHERE subscriber_id = $1 AND group_id = $2",
					vars["subID"], vars["groupID3"]).Scan(&dbCount)
				if err != nil {
					t.Fatalf("failed to query pc_group_devices: %v", err)
				}
				if dbCount != 100 {
					t.Errorf("expected 100 devices in DB for groupID3, found %d", dbCount)
				}
			},
		},
		// Test 7 — v1 API Contract & Idempotency:
		// Step 7a: Assign single device using v1 endpoint -> flat GroupDevice response
		{
			ID:             "TC-V1-ADD-DEVICE-SUCCESS",
			Desc:           "v1 endpoint assigns single device and returns flat GroupDevice response",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"02:00:00:00:00:50"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal v1 response: %v", err)
				}
				if resp.ClientMAC != "02:00:00:00:00:50" || resp.GroupID != vars["groupID1"] || resp.SubscriberID != vars["subID"] {
					t.Errorf("unexpected v1 response fields: %+v", resp)
				}
				if len(resp.ConfigRaw) == 0 {
					t.Errorf("expected non-empty config-raw in v1 write response")
				}

				var hash string
				if err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT policy_hash FROM pc_policy_state WHERE subscriber_id = $1",
					vars["subID"]).Scan(&hash); err != nil {
					t.Fatalf("failed to query v1 initial policy_hash: %v", err)
				}
				vars["v1InitialHash"] = hash
			},
		},
		// Step 7b: Repeat identical v1 request -> idempotent, returns flat response with effective config-raw, policy_hash unchanged
		{
			ID:             "TC-V1-ADD-DEVICE-IDEMPOTENT",
			Desc:           "v1 endpoint idempotent retry returns effective config-raw and preserves policy_hash",
			Method:         http.MethodPost,
			URL:            "/api/v1/subscribers/{subID}/groups/{groupID1}/devices",
			RequestBody:    `{"client_mac":"02:00:00:00:00:50"}`,
			ExpectedStatus: http.StatusOK,
			Verify: func(t *testing.T, body []byte, vars map[string]string) {
				var resp models.GroupDeviceWriteResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Fatalf("failed to unmarshal v1 idempotent response: %v", err)
				}
				if resp.ClientMAC != "02:00:00:00:00:50" || len(resp.ConfigRaw) == 0 {
					t.Fatalf("v1 idempotent response missing device or config-raw: %+v", resp)
				}

				var currentHash string
				if err := dbConn.Pool.QueryRow(context.Background(),
					"SELECT policy_hash FROM pc_policy_state WHERE subscriber_id = $1",
					vars["subID"]).Scan(&currentHash); err != nil {
					t.Fatalf("failed to query pc_policy_state after v1 idempotent request: %v", err)
				}
				if currentHash != vars["v1InitialHash"] {
					t.Errorf("expected policy_hash to remain unchanged (%s), but got %s", vars["v1InitialHash"], currentHash)
				}
			},
		},
	}

	runTestSuite(t, app, vars, testCases)
}
func TestListScheduleGroups(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuth := func(c fiber.Ctx) error {
		return c.Next()
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	ctx := context.Background()

	insertSchedule := func(subID, schID, name string, configIdx int) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_schedules (id, subscriber_id, config_index, name, enabled, action_type, target_kind, start_minute, stop_minute, weekdays, created_at, updated_at)
			VALUES ($1, $2, $3, $4, true, 'BLOCK', 'INTERNET', 60, 120, ARRAY[0,1,2,3,4,5,6]::smallint[], now(), now())
		`, schID, subID, configIdx, name)
		if err != nil {
			t.Fatalf("failed to insert test schedule: %v", err)
		}
	}

	insertGroup := func(subID, grpID, name string, configIdx int) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_groups (id, subscriber_id, config_index, name, created_at, updated_at)
			VALUES ($1, $2, $3, $4, now(), now())
		`, grpID, subID, configIdx, name)
		if err != nil {
			t.Fatalf("failed to insert test group: %v", err)
		}
	}

	linkGroupSchedule := func(subID, grpID, schID string) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_group_schedules (subscriber_id, group_id, schedule_id, created_at)
			VALUES ($1, $2, $3, now())
		`, subID, grpID, schID)
		if err != nil {
			t.Fatalf("failed to link group and schedule: %v", err)
		}
	}

	insertDevice := func(subID, grpID, mac string) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_group_devices (subscriber_id, group_id, client_mac, created_at, updated_at)
			VALUES ($1, $2, $3::macaddr, now(), now())
		`, subID, grpID, mac)
		if err != nil {
			t.Fatalf("failed to insert test device: %v", err)
		}
	}

	doGet := func(subID, schID string) (int, []byte) {
		t.Helper()
		url := fmt.Sprintf("/api/v1/subscribers/%s/schedules/%s/groups", subID, schID)
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("Authorization", "Bearer expected-token")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("failed to perform request: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	// Test 1 — Invalid UUIDs
	tRun(t, "TC-SCHED-GROUPS-001", "Invalid UUIDs rejected with 400 Bad Request", func(t *testing.T) {
		subtests := []struct {
			name  string
			subID string
			schID string
		}{
			{
				name:  "invalid subscriber_id",
				subID: "invalid-sub-uuid",
				schID: uuid.New().String(),
			},
			{
				name:  "invalid schedule_id",
				subID: uuid.New().String(),
				schID: "invalid-sch-uuid",
			},
		}

		for _, st := range subtests {
			t.Run(st.name, func(t *testing.T) {
				status, body := doGet(st.subID, st.schID)
				if status != http.StatusBadRequest {
					t.Errorf("expected status 400, got %d. Body: %s", status, string(body))
				}
				var errResp models.ErrorResponse
				if err := json.Unmarshal(body, &errResp); err != nil {
					t.Fatalf("failed to unmarshal error response: %v", err)
				}
				if errResp.Error.Code != "invalid_request" {
					t.Errorf("expected error code invalid_request, got %s", errResp.Error.Code)
				}
			})
		}
	})

	// Test 2 — Schedule not found / subscriber isolation
	tRun(t, "TC-SCHED-GROUPS-002", "Schedule not found and subscriber isolation return 404", func(t *testing.T) {
		subA := uuid.New().String()
		subB := uuid.New().String()
		schA := uuid.New().String()
		grpA := uuid.New().String()

		insertSchedule(subA, schA, "SubA Schedule", 1)
		insertGroup(subA, grpA, "SubA Group", 1)
		linkGroupSchedule(subA, grpA, schA)

		t.Run("schedule does not exist for subscriber", func(t *testing.T) {
			nonExistentSch := uuid.New().String()
			status, body := doGet(subA, nonExistentSch)
			if status != http.StatusNotFound {
				t.Errorf("expected status 404, got %d. Body: %s", status, string(body))
			}
			var errResp models.ErrorResponse
			if err := json.Unmarshal(body, &errResp); err != nil {
				t.Fatalf("failed to unmarshal error response: %v", err)
			}
			if errResp.Error.Code != "schedule_not_found" {
				t.Errorf("expected error code schedule_not_found, got %s", errResp.Error.Code)
			}
		})

		t.Run("cross-subscriber isolation: schedule belongs to another subscriber", func(t *testing.T) {
			status, body := doGet(subB, schA)
			if status != http.StatusNotFound {
				t.Errorf("expected status 404 for cross-subscriber schedule, got %d. Body: %s", status, string(body))
			}
			var errResp models.ErrorResponse
			if err := json.Unmarshal(body, &errResp); err != nil {
				t.Fatalf("failed to unmarshal error response: %v", err)
			}
			if errResp.Error.Code != "schedule_not_found" {
				t.Errorf("expected error code schedule_not_found, got %s", errResp.Error.Code)
			}
		})
	})

	// Test 3 — Schedule exists but has no groups
	tRun(t, "TC-SCHED-GROUPS-003", "Schedule exists but has no groups returns 200 with empty array", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		insertSchedule(subID, schID, "Empty Schedule", 1)

		status, body := doGet(subID, schID)
		if status != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status, string(body))
		}

		if strings.TrimSpace(string(body)) != "[]" {
			t.Errorf("expected exact empty array '[]', got: %s", string(body))
		}

		var groups []models.GroupWithDeviceCount
		if err := json.Unmarshal(body, &groups); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups) != 0 {
			t.Errorf("expected 0 groups, got %d", len(groups))
		}
	})

	// Test 4 — One associated group
	tRun(t, "TC-SCHED-GROUPS-004", "One associated group returns 200 with device_count == 0", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grpID := uuid.New().String()

		insertSchedule(subID, schID, "Single Group Schedule", 1)
		insertGroup(subID, grpID, "Single Group", 1)
		linkGroupSchedule(subID, grpID, schID)

		status, body := doGet(subID, schID)
		if status != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status, string(body))
		}

		var groups []models.GroupWithDeviceCount
		if err := json.Unmarshal(body, &groups); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups) != 1 {
			t.Fatalf("expected exactly 1 group, got %d", len(groups))
		}
		if groups[0].ID != grpID {
			t.Errorf("expected group ID %s, got %s", grpID, groups[0].ID)
		}
		if groups[0].Name != "Single Group" {
			t.Errorf("expected group name 'Single Group', got %s", groups[0].Name)
		}
		if groups[0].DeviceCount != 0 {
			t.Errorf("expected device_count == 0, got %d", groups[0].DeviceCount)
		}
	})

	// Test 5 — Multiple associated groups + ordering
	tRun(t, "TC-SCHED-GROUPS-005", "Multiple associated groups ordered by config_index ASC without duplicates", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		insertSchedule(subID, schID, "Multi-Group Schedule", 1)

		grp1 := uuid.New().String()
		grp2 := uuid.New().String()
		grp3 := uuid.New().String()

		// Insert groups out of order to verify config_index ASC ordering
		insertGroup(subID, grp2, "Group 2", 2)
		insertGroup(subID, grp3, "Group 3", 3)
		insertGroup(subID, grp1, "Group 1", 1)

		linkGroupSchedule(subID, grp1, schID)
		linkGroupSchedule(subID, grp2, schID)
		linkGroupSchedule(subID, grp3, schID)

		status, body := doGet(subID, schID)
		if status != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status, string(body))
		}

		var groups []models.GroupWithDeviceCount
		if err := json.Unmarshal(body, &groups); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups) != 3 {
			t.Fatalf("expected 3 groups, got %d", len(groups))
		}

		expectedOrder := []string{grp1, grp2, grp3}
		seen := make(map[string]bool)
		for i, g := range groups {
			if g.ID != expectedOrder[i] {
				t.Errorf("index %d: expected group ID %s, got %s", i, expectedOrder[i], g.ID)
			}
			if seen[g.ID] {
				t.Errorf("duplicate group returned: %s", g.ID)
			}
			seen[g.ID] = true
		}
	})

	// Test 6 — Device counts
	tRun(t, "TC-SCHED-GROUPS-006", "Device counts correctly aggregated for zero and non-zero devices", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		insertSchedule(subID, schID, "Device Count Schedule", 1)

		grpZero := uuid.New().String()
		grpOne := uuid.New().String()
		grpMulti := uuid.New().String()

		insertGroup(subID, grpZero, "Group Zero", 1)
		insertGroup(subID, grpOne, "Group One", 2)
		insertGroup(subID, grpMulti, "Group Multi", 3)

		linkGroupSchedule(subID, grpZero, schID)
		linkGroupSchedule(subID, grpOne, schID)
		linkGroupSchedule(subID, grpMulti, schID)

		insertDevice(subID, grpOne, "00:11:22:33:44:01")
		insertDevice(subID, grpMulti, "00:11:22:33:44:02")
		insertDevice(subID, grpMulti, "00:11:22:33:44:03")
		insertDevice(subID, grpMulti, "00:11:22:33:44:04")

		status, body := doGet(subID, schID)
		if status != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status, string(body))
		}

		var groups []models.GroupWithDeviceCount
		if err := json.Unmarshal(body, &groups); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups) != 3 {
			t.Fatalf("expected 3 groups, got %d", len(groups))
		}

		counts := make(map[string]int)
		for _, g := range groups {
			counts[g.ID] = g.DeviceCount
		}

		if counts[grpZero] != 0 {
			t.Errorf("expected 0 devices for grpZero, got %d", counts[grpZero])
		}
		if counts[grpOne] != 1 {
			t.Errorf("expected 1 device for grpOne, got %d", counts[grpOne])
		}
		if counts[grpMulti] != 3 {
			t.Errorf("expected 3 devices for grpMulti, got %d", counts[grpMulti])
		}
	})

	// Test 7 — Multiple schedules isolation
	tRun(t, "TC-SCHED-GROUPS-007", "Multiple schedules isolation ensures only target schedule groups returned", func(t *testing.T) {
		subID := uuid.New().String()
		sch1 := uuid.New().String()
		sch2 := uuid.New().String()

		insertSchedule(subID, sch1, "Schedule 1", 1)
		insertSchedule(subID, sch2, "Schedule 2", 2)

		grp1 := uuid.New().String()
		grp2 := uuid.New().String()

		insertGroup(subID, grp1, "Group 1", 1)
		insertGroup(subID, grp2, "Group 2", 2)

		linkGroupSchedule(subID, grp1, sch1)
		linkGroupSchedule(subID, grp2, sch2)

		// Requesting sch1 must return only grp1
		status1, body1 := doGet(subID, sch1)
		if status1 != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status1, string(body1))
		}
		var groups1 []models.GroupWithDeviceCount
		if err := json.Unmarshal(body1, &groups1); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups1) != 1 {
			t.Fatalf("expected exactly 1 group for sch1, got %d", len(groups1))
		}
		if groups1[0].ID != grp1 {
			t.Errorf("expected group %s for sch1, got %s", grp1, groups1[0].ID)
		}

		// Requesting sch2 must return only grp2
		status2, body2 := doGet(subID, sch2)
		if status2 != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status2, string(body2))
		}
		var groups2 []models.GroupWithDeviceCount
		if err := json.Unmarshal(body2, &groups2); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}
		if len(groups2) != 1 {
			t.Fatalf("expected exactly 1 group for sch2, got %d", len(groups2))
		}
		if groups2[0].ID != grp2 {
			t.Errorf("expected group %s for sch2, got %s", grp2, groups2[0].ID)
		}
	})

	// Test 8 — Device changes reflected
	tRun(t, "TC-SCHED-GROUPS-008", "Device count dynamically reflects changes when devices added or removed", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grpID := uuid.New().String()

		insertSchedule(subID, schID, "Dynamic Count Schedule", 1)
		insertGroup(subID, grpID, "Dynamic Group", 1)
		linkGroupSchedule(subID, grpID, schID)

		// 1. Initial count with 2 devices
		insertDevice(subID, grpID, "00:11:22:33:44:A1")
		insertDevice(subID, grpID, "00:11:22:33:44:A2")

		status1, body1 := doGet(subID, schID)
		if status1 != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status1, string(body1))
		}
		var groups1 []models.GroupWithDeviceCount
		if err := json.Unmarshal(body1, &groups1); err != nil || len(groups1) != 1 {
			t.Fatalf("failed to unmarshal or unexpected groups: %v", err)
		}
		if groups1[0].DeviceCount != 2 {
			t.Errorf("expected device_count == 2, got %d", groups1[0].DeviceCount)
		}

		// 2. Remove one device
		_, err := dbConn.Pool.Exec(ctx, "DELETE FROM pc_group_devices WHERE subscriber_id = $1 AND client_mac = '00:11:22:33:44:A1'::macaddr", subID)
		if err != nil {
			t.Fatalf("failed to delete device: %v", err)
		}

		status2, body2 := doGet(subID, schID)
		if status2 != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status2, string(body2))
		}
		var groups2 []models.GroupWithDeviceCount
		if err := json.Unmarshal(body2, &groups2); err != nil || len(groups2) != 1 {
			t.Fatalf("failed to unmarshal or unexpected groups: %v", err)
		}
		if groups2[0].DeviceCount != 1 {
			t.Errorf("expected device_count == 1 after removing a device, got %d", groups2[0].DeviceCount)
		}

		// 3. Add two more devices (total now 3)
		insertDevice(subID, grpID, "00:11:22:33:44:A3")
		insertDevice(subID, grpID, "00:11:22:33:44:A4")

		status3, body3 := doGet(subID, schID)
		if status3 != http.StatusOK {
			t.Fatalf("expected status 200, got %d. Body: %s", status3, string(body3))
		}
		var groups3 []models.GroupWithDeviceCount
		if err := json.Unmarshal(body3, &groups3); err != nil || len(groups3) != 1 {
			t.Fatalf("failed to unmarshal or unexpected groups: %v", err)
		}
		if groups3[0].DeviceCount != 3 {
			t.Errorf("expected device_count == 3 after adding devices, got %d", groups3[0].DeviceCount)
		}
	})
}

func TestLinkScheduleGroups(t *testing.T) {
	dbConn := initTestDB(t)
	if dbConn == nil {
		return
	}
	defer dbConn.Close()

	app := fiber.New()
	mockAuth := func(c fiber.Ctx) error {
		return c.Next()
	}

	routes.RegisterPublic(app, routes.Deps{
		DB:          dbConn,
		AuthHandler: mockAuth,
		Subsystem:   subsysteroutes.Config{},
	})

	ctx := context.Background()

	insertSchedule := func(subID, schID, name string, configIdx int) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_schedules (id, subscriber_id, config_index, name, enabled, action_type, target_kind, start_minute, stop_minute, weekdays, created_at, updated_at)
			VALUES ($1, $2, $3, $4, true, 'BLOCK', 'INTERNET', 60, 120, ARRAY[0,1,2,3,4,5,6]::smallint[], now(), now())
		`, schID, subID, configIdx, name)
		if err != nil {
			t.Fatalf("failed to insert test schedule: %v", err)
		}
	}

	insertGroup := func(subID, grpID, name string, configIdx int) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_groups (id, subscriber_id, config_index, name, created_at, updated_at)
			VALUES ($1, $2, $3, $4, now(), now())
		`, grpID, subID, configIdx, name)
		if err != nil {
			t.Fatalf("failed to insert test group: %v", err)
		}
	}

	insertDevice := func(subID, grpID, mac string) {
		t.Helper()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_group_devices (subscriber_id, group_id, client_mac, created_at, updated_at)
			VALUES ($1, $2, $3::macaddr, now(), now())
		`, subID, grpID, mac)
		if err != nil {
			t.Fatalf("failed to insert test device: %v", err)
		}
	}

	doPost := func(subID, schID, payload string) (int, []byte) {
		t.Helper()
		url := fmt.Sprintf("/api/v1/subscribers/%s/schedules/%s/groups", subID, schID)
		req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("failed to execute POST request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("failed to read response body: %v", err)
		}
		return resp.StatusCode, body
	}

	doGet := func(subID, schID string) (int, []byte) {
		t.Helper()
		url := fmt.Sprintf("/api/v1/subscribers/%s/schedules/%s/groups", subID, schID)
		req := httptest.NewRequest(http.MethodGet, url, nil)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatalf("failed to execute GET request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("failed to read response body: %v", err)
		}
		return resp.StatusCode, body
	}

	countLinks := func(subID, schID string) int {
		t.Helper()
		var cnt int
		err := dbConn.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pc_group_schedules WHERE subscriber_id = $1 AND schedule_id = $2", subID, schID).Scan(&cnt)
		if err != nil {
			t.Fatalf("failed to count links: %v", err)
		}
		return cnt
	}

	getPolicyHash := func(subID string) string {
		t.Helper()
		var hash string
		err := dbConn.Pool.QueryRow(ctx, "SELECT policy_hash FROM pc_policy_state WHERE subscriber_id = $1", subID).Scan(&hash)
		if err != nil {
			t.Fatalf("failed to read policy_hash: %v", err)
		}
		return hash
	}

	t.Run("ValidationErrors", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grpID := uuid.New().String()
		insertSchedule(subID, schID, "Val Sch", 1)
		insertGroup(subID, grpID, "Val Grp", 1)

		var twentyOne []string
		for i := 0; i < 21; i++ {
			twentyOne = append(twentyOne, fmt.Sprintf("%q", uuid.New().String()))
		}

		cases := []struct {
			name    string
			sub     string
			sch     string
			payload string
		}{
			{"invalid subscriber UUID", "not-a-uuid", schID, fmt.Sprintf(`{"group_ids":[%q]}`, grpID)},
			{"invalid schedule UUID", subID, "not-a-uuid", fmt.Sprintf(`{"group_ids":[%q]}`, grpID)},
			{"malformed JSON", subID, schID, `{invalid`},
			{"missing group_ids", subID, schID, `{}`},
			{"null group_ids", subID, schID, `{"group_ids":null}`},
			{"empty group_ids", subID, schID, `{"group_ids":[]}`},
			{"unknown extra field", subID, schID, fmt.Sprintf(`{"group_ids":[%q],"extra":1}`, grpID)},
			{"singular group_id field", subID, schID, fmt.Sprintf(`{"group_id":%q}`, grpID)},
			{"invalid UUID entry", subID, schID, `{"group_ids":["not-a-uuid"]}`},
			{"null entry", subID, schID, `{"group_ids":[null]}`},
			{"duplicate UUID", subID, schID, fmt.Sprintf(`{"group_ids":[%q,%q]}`, grpID, grpID)},
			{"case-insensitive duplicate UUID", subID, schID, fmt.Sprintf(`{"group_ids":[%q,%q]}`, strings.ToLower(grpID), strings.ToUpper(grpID))},
			{"exceeds max bulk limit of 20", subID, schID, fmt.Sprintf(`{"group_ids":[%s]}`, strings.Join(twentyOne, ","))},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				status, _ := doPost(tc.sub, tc.sch, tc.payload)
				if status != http.StatusBadRequest {
					t.Errorf("expected 400, got %d", status)
				}
			})
		}
		if got := countLinks(subID, schID); got != 0 {
			t.Errorf("expected 0 links after validation failures, got %d", got)
		}
	})

	t.Run("NotFoundAndAtomicity", func(t *testing.T) {
		subA := uuid.New().String()
		subB := uuid.New().String()
		schA := uuid.New().String()
		schB := uuid.New().String()
		grpA := uuid.New().String()
		grpB := uuid.New().String()

		insertSchedule(subA, schA, "Sch A", 1)
		insertSchedule(subB, schB, "Sch B", 1)
		insertGroup(subA, grpA, "Grp A", 1)
		insertGroup(subB, grpB, "Grp B", 1)

		// Missing schedule
		if status, _ := doPost(subA, uuid.New().String(), fmt.Sprintf(`{"group_ids":[%q]}`, grpA)); status != http.StatusNotFound {
			t.Errorf("expected 404 for missing schedule, got %d", status)
		}

		// Cross-subscriber schedule
		if status, _ := doPost(subA, schB, fmt.Sprintf(`{"group_ids":[%q]}`, grpA)); status != http.StatusNotFound {
			t.Errorf("expected 404 for cross-subscriber schedule, got %d", status)
		}

		// Mix of valid + missing group (must rollback atomically)
		if status, _ := doPost(subA, schA, fmt.Sprintf(`{"group_ids":[%q,%q]}`, grpA, uuid.New().String())); status != http.StatusNotFound {
			t.Errorf("expected 404 for missing group in batch, got %d", status)
		}
		if got := countLinks(subA, schA); got != 0 {
			t.Fatalf("expected atomic rollback (0 links), got %d", got)
		}

		// Mix of own + cross-subscriber group (must rollback atomically)
		if status, _ := doPost(subA, schA, fmt.Sprintf(`{"group_ids":[%q,%q]}`, grpA, grpB)); status != http.StatusNotFound {
			t.Errorf("expected 404 for cross-subscriber group in batch, got %d", status)
		}
		if got := countLinks(subA, schA); got != 0 {
			t.Fatalf("expected atomic rollback (0 links), got %d", got)
		}
	})

	t.Run("AppendAndIdempotencyAndPolicyHash", func(t *testing.T) {
		subID := uuid.New().String()
		schID := uuid.New().String()
		grp1 := uuid.New().String()
		grp2 := uuid.New().String()
		grp3 := uuid.New().String()

		insertSchedule(subID, schID, "Bedtime", 1)
		insertGroup(subID, grp1, "Kids", 1)
		insertGroup(subID, grp2, "Teens", 2)
		insertGroup(subID, grp3, "Guests", 3)
		insertDevice(subID, grp1, "00:11:22:33:55:01")
		insertDevice(subID, grp2, "00:11:22:33:55:02")

		// 1. Link grp1
		status1, body1 := doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q]}`, strings.ToUpper(grp1)))
		if status1 != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", status1, string(body1))
		}
		var resp1 models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body1, &resp1); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if len(resp1.Links) != 1 || resp1.Links[0].GroupID != grp1 || resp1.Links[0].ScheduleID != schID {
			t.Fatalf("unexpected links: %+v", resp1.Links)
		}
		if len(resp1.ConfigRaw) == 0 {
			t.Errorf("expected non-empty config-raw")
		}
		hash1 := getPolicyHash(subID)
		createdAt1 := resp1.Links[0].CreatedAt

		// 2. Full idempotent retry: policy_hash must stay unchanged, created_at preserved, config-raw still returned
		status2, body2 := doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q]}`, grp1))
		if status2 != http.StatusOK {
			t.Fatalf("expected 200 on idempotent retry, got %d: %s", status2, string(body2))
		}
		var resp2 models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body2, &resp2); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !resp2.Links[0].CreatedAt.Equal(createdAt1) {
			t.Errorf("expected created_at preserved (%v), got %v", createdAt1, resp2.Links[0].CreatedAt)
		}
		if len(resp2.ConfigRaw) == 0 {
			t.Errorf("expected effective config-raw on idempotent retry")
		}
		if hash2 := getPolicyHash(subID); hash2 != hash1 {
			t.Errorf("expected policy_hash unchanged on no-op retry (%s != %s)", hash2, hash1)
		}

		// 3. Partial append: [grp1 (existing), grp2 (new), grp3 (new)]
		status3, body3 := doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q,%q,%q]}`, grp1, grp2, grp3))
		if status3 != http.StatusOK {
			t.Fatalf("expected 200 on append, got %d: %s", status3, string(body3))
		}
		var resp3 models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body3, &resp3); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if len(resp3.Links) != 3 {
			t.Fatalf("expected 3 links, got %d", len(resp3.Links))
		}
		if !resp3.Links[0].CreatedAt.Equal(createdAt1) {
			t.Errorf("expected existing link created_at preserved")
		}
		if hash3 := getPolicyHash(subID); hash3 == hash1 {
			t.Errorf("expected policy_hash to update when new links are added")
		}

		// 4. Verify GET returns all 3 groups
		getStatus, getBody := doGet(subID, schID)
		if getStatus != http.StatusOK {
			t.Fatalf("expected 200 from GET, got %d: %s", getStatus, string(getBody))
		}
		var groups []models.GroupWithDeviceCount
		if err := json.Unmarshal(getBody, &groups); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if len(groups) != 3 {
			t.Fatalf("expected 3 linked groups from GET, got %d", len(groups))
		}
	})

	t.Run("StalePolicyHashRepairOnRetry", func(t *testing.T) {
		doUnlink := func(subID, grpID, schID string) (int, []byte) {
			t.Helper()
			url := fmt.Sprintf("/api/v1/subscribers/%s/groups/%s/schedules/%s", subID, grpID, schID)
			req := httptest.NewRequest(http.MethodDelete, url, nil)
			resp, err := app.Test(req)
			if err != nil {
				t.Fatalf("failed to execute DELETE request: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("failed to read DELETE response body: %v", err)
			}
			return resp.StatusCode, body
		}

		getLinkCreatedAt := func(subID, grpID, schID string) time.Time {
			t.Helper()
			var ts time.Time
			err := dbConn.Pool.QueryRow(ctx, `
				SELECT created_at
				FROM pc_group_schedules
				WHERE subscriber_id = $1 AND group_id = $2 AND schedule_id = $3
			`, subID, grpID, schID).Scan(&ts)
			if err != nil {
				t.Fatalf("failed to fetch persisted created_at: %v", err)
			}
			return ts
		}

		installHashWriteFailTrigger := func(targetSubID string, op string) func() {
			t.Helper()
			fnName := "fail_policy_state_" + strings.ReplaceAll(uuid.New().String(), "-", "")
			trgName := "trg_" + fnName
			drop := func() {
				_, _ = dbConn.Pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON pc_policy_state", trgName))
				_, _ = dbConn.Pool.Exec(ctx, fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", fnName))
			}
			t.Cleanup(drop)

			createFn := fmt.Sprintf(`
				CREATE FUNCTION %s() RETURNS trigger AS $$
				BEGIN
					IF NEW.subscriber_id = '%s'::uuid THEN
						RAISE EXCEPTION 'simulated pc_policy_state write failure';
					END IF;
					RETURN NEW;
				END;
				$$ LANGUAGE plpgsql;
			`, fnName, targetSubID)
			if _, err := dbConn.Pool.Exec(ctx, createFn); err != nil {
				t.Fatalf("failed to create trigger function: %v", err)
			}
			createTrg := fmt.Sprintf(`
				CREATE TRIGGER %s BEFORE %s ON pc_policy_state
				FOR EACH ROW EXECUTE FUNCTION %s();
			`, trgName, op, fnName)
			if _, err := dbConn.Pool.Exec(ctx, createTrg); err != nil {
				t.Fatalf("failed to create trigger: %v", err)
			}
			return drop
		}

		// Case 1: known hash H1 -> fail UPDATE after link commit (500) -> retry repairs H2 -> unlink emits H1
		subID := uuid.New().String()
		schID := uuid.New().String()
		grp1 := uuid.New().String()
		grp2 := uuid.New().String()

		insertSchedule(subID, schID, "Repair Schedule", 1)
		insertGroup(subID, grp1, "Repair G1", 1)
		insertGroup(subID, grp2, "Repair G2", 2)
		insertDevice(subID, grp1, "00:11:22:33:66:01")
		insertDevice(subID, grp2, "00:11:22:33:66:02")

		// Establish H1
		st, body := doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q]}`, grp1))
		if st != http.StatusOK {
			t.Fatalf("setup link grp1 failed: %d %s", st, string(body))
		}
		h1 := getPolicyHash(subID)

		// Fail the real pc_policy_state UPDATE during POST grp2 (after pc_group_schedules commits)
		dropFail1 := installHashWriteFailTrigger(subID, "UPDATE")
		st, body = doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q]}`, grp2))
		dropFail1()
		if st != http.StatusInternalServerError {
			t.Fatalf("expected 500 when hash UPDATE fails, got %d: %s", st, string(body))
		}
		// Link must already be committed while policy_hash remains stale at H1
		if cnt := countLinks(subID, schID); cnt != 2 {
			t.Fatalf("expected grp2 link committed before hash failure (2 rows), got %d", cnt)
		}
		createdAtG2 := getLinkCreatedAt(subID, grp2, schID)
		if gotHash := getPolicyHash(subID); gotHash != h1 {
			t.Fatalf("expected stale hash H1 (%s) after failed hash write, got %s", h1, gotHash)
		}

		// Retry identical payload -> must repair hash to H2, preserve created_at, return non-empty snapshot
		st, body = doPost(subID, schID, fmt.Sprintf(`{"group_ids":[%q]}`, grp2))
		if st != http.StatusOK {
			t.Fatalf("retry failed: %d %s", st, string(body))
		}
		var retryResp models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &retryResp); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !retryResp.Links[0].CreatedAt.Equal(createdAtG2) {
			t.Errorf("expected created_at preserved on repair retry (%v), got %v", createdAtG2, retryResp.Links[0].CreatedAt)
		}
		if len(retryResp.ConfigRaw) == 0 {
			t.Errorf("expected non-empty config-raw on repair retry")
		}
		h2 := getPolicyHash(subID)
		if h2 == h1 || h2 == "" {
			t.Fatalf("expected policy_hash repaired to new H2 != H1 (%s), got %q", h1, h2)
		}

		// Unlinking grp2 returns policy to H1 and must emit non-empty config-raw update
		delSt, delBody := doUnlink(subID, grp2, schID)
		if delSt != http.StatusOK {
			t.Fatalf("unlink grp2 failed: %d %s", delSt, string(delBody))
		}
		var delResp models.ConfigRawResponse
		if err := json.Unmarshal(delBody, &delResp); err != nil {
			t.Fatalf("unmarshal unlink failed: %v", err)
		}
		if len(delResp.ConfigRaw) == 0 {
			t.Fatalf("expected non-empty config-raw when unlinking back to H1, got: %s", string(delBody))
		}
		if gotHash := getPolicyHash(subID); gotHash != h1 {
			t.Errorf("expected policy_hash back at H1 (%s), got %s", h1, gotHash)
		}

		// Case 2: no hash row yet -> fail INSERT after link commit (500) -> retry repairs hash -> unlink emits explicit []
		sub2 := uuid.New().String()
		sch2 := uuid.New().String()
		grpOnly := uuid.New().String()
		insertSchedule(sub2, sch2, "Clear Last Rule", 1)
		insertGroup(sub2, grpOnly, "Only Group", 1)
		insertDevice(sub2, grpOnly, "00:11:22:33:66:03")

		dropFail2 := installHashWriteFailTrigger(sub2, "INSERT")
		st, body = doPost(sub2, sch2, fmt.Sprintf(`{"group_ids":[%q]}`, grpOnly))
		dropFail2()
		if st != http.StatusInternalServerError {
			t.Fatalf("expected 500 when initial hash INSERT fails, got %d: %s", st, string(body))
		}
		if cnt := countLinks(sub2, sch2); cnt != 1 {
			t.Fatalf("expected grpOnly link committed before hash failure (1 row), got %d", cnt)
		}
		createdAtOnly := getLinkCreatedAt(sub2, grpOnly, sch2)
		var stateCount int
		if err := dbConn.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pc_policy_state WHERE subscriber_id = $1", sub2).Scan(&stateCount); err != nil {
			t.Fatalf("failed to check pc_policy_state row: %v", err)
		}
		if stateCount != 0 {
			t.Fatalf("expected no pc_policy_state row after failed INSERT, got %d", stateCount)
		}

		// Retry identical payload -> repairs policy_hash, preserves created_at, returns non-empty snapshot
		st, body = doPost(sub2, sch2, fmt.Sprintf(`{"group_ids":[%q]}`, grpOnly))
		if st != http.StatusOK {
			t.Fatalf("retry grpOnly failed: %d %s", st, string(body))
		}
		var retryOnlyResp models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &retryOnlyResp); err != nil {
			t.Fatalf("unmarshal retryOnly failed: %v", err)
		}
		if !retryOnlyResp.Links[0].CreatedAt.Equal(createdAtOnly) {
			t.Errorf("expected created_at preserved (%v), got %v", createdAtOnly, retryOnlyResp.Links[0].CreatedAt)
		}
		if len(retryOnlyResp.ConfigRaw) == 0 {
			t.Errorf("expected non-empty config-raw on retryOnly")
		}
		hOnly := getPolicyHash(sub2)
		if hOnly == "" {
			t.Fatalf("expected non-empty hash repaired after retryOnly")
		}

		// Unlinking the last rule must emit explicit empty JSON array [] (not null)
		delSt, delBody = doUnlink(sub2, grpOnly, sch2)
		if delSt != http.StatusOK {
			t.Fatalf("unlink grpOnly failed: %d %s", delSt, string(delBody))
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(delBody, &rawMap); err != nil {
			t.Fatalf("unmarshal raw unlink failed: %v", err)
		}
		if strings.TrimSpace(string(rawMap["config-raw"])) != "[]" {
			t.Fatalf("expected explicit empty array [] when clearing last rule, got %s", string(rawMap["config-raw"]))
		}
		if gotHash := getPolicyHash(sub2); gotHash != "" {
			t.Errorf("expected empty policy_hash after clearing last rule, got %q", gotHash)
		}
	})

	t.Run("ConcurrentReversedBatchesPreserveOrderAndTimestamps", func(t *testing.T) {
		// Open a second dedicated DB pool so both concurrent requests strictly use separate DB connections.
		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("failed to load config for second DB connection: %v", err)
		}
		logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
		dbConn2, err := db.Connect(ctx, cfg.Database, logger)
		if err != nil {
			t.Fatalf("failed to open second DB connection: %v", err)
		}
		defer dbConn2.Close()

		app2 := fiber.New()
		routes.RegisterPublic(app2, routes.Deps{
			DB:          dbConn2,
			AuthHandler: mockAuth,
			Subsystem:   subsysteroutes.Config{},
		})

		doPostOn := func(target *fiber.App, subID, schID, payload string) (int, []byte) {
			t.Helper()
			url := fmt.Sprintf("/api/v1/subscribers/%s/schedules/%s/groups", subID, schID)
			req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			resp, err := target.Test(req)
			if err != nil {
				t.Fatalf("failed to execute concurrent POST: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("failed to read concurrent response body: %v", err)
			}
			return resp.StatusCode, body
		}

		const iterations = 10
		for i := 0; i < iterations; i++ {
			subID := uuid.New().String()
			schID := uuid.New().String()
			grpA := uuid.New().String()
			grpB := uuid.New().String()
			grpC := uuid.New().String()

			insertSchedule(subID, schID, fmt.Sprintf("Conc Sch %d", i), 1)
			insertGroup(subID, grpA, "Conc G1", 1)
			insertGroup(subID, grpB, "Conc G2", 2)
			insertGroup(subID, grpC, "Conc G3", 3)
			insertDevice(subID, grpA, "00:11:22:33:77:01")
			insertDevice(subID, grpB, "00:11:22:33:77:02")
			insertDevice(subID, grpC, "00:11:22:33:77:03")

			forwardPayload := fmt.Sprintf(`{"group_ids":[%q,%q,%q]}`, grpA, grpB, grpC)
			reversePayload := fmt.Sprintf(`{"group_ids":[%q,%q,%q]}`, grpC, grpB, grpA)

			type result struct {
				status int
				body   []byte
			}
			results := make([]result, 2)
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-start
				st, body := doPostOn(app, subID, schID, forwardPayload)
				results[0] = result{status: st, body: body}
			}()
			go func() {
				defer wg.Done()
				<-start
				st, body := doPostOn(app2, subID, schID, reversePayload)
				results[1] = result{status: st, body: body}
			}()

			close(start)
			wg.Wait()

			if results[0].status != http.StatusOK || results[1].status != http.StatusOK {
				t.Fatalf("iteration %d: expected both 200 OK, got forward=%d (%s) reverse=%d (%s)",
					i, results[0].status, string(results[0].body), results[1].status, string(results[1].body))
			}

			var respFwd, respRev models.ScheduleGroupLinkResponse
			if err := json.Unmarshal(results[0].body, &respFwd); err != nil {
				t.Fatalf("unmarshal forward failed: %v", err)
			}
			if err := json.Unmarshal(results[1].body, &respRev); err != nil {
				t.Fatalf("unmarshal reverse failed: %v", err)
			}

			if len(respFwd.Links) != 3 || len(respRev.Links) != 3 {
				t.Fatalf("expected 3 links in both responses, got %d and %d", len(respFwd.Links), len(respRev.Links))
			}
			if len(respFwd.ConfigRaw) == 0 || len(respRev.ConfigRaw) == 0 {
				t.Fatalf("iteration %d: expected non-empty config-raw in both responses", i)
			}

			// Verify each response preserved its own input order.
			wantFwd := []string{grpA, grpB, grpC}
			wantRev := []string{grpC, grpB, grpA}
			fwdTimes := make(map[string]time.Time, 3)
			revTimes := make(map[string]time.Time, 3)
			for idx := 0; idx < 3; idx++ {
				if respFwd.Links[idx].GroupID != wantFwd[idx] {
					t.Fatalf("iteration %d: forward[%d] = %s, want %s", i, idx, respFwd.Links[idx].GroupID, wantFwd[idx])
				}
				if respRev.Links[idx].GroupID != wantRev[idx] {
					t.Fatalf("iteration %d: reverse[%d] = %s, want %s", i, idx, respRev.Links[idx].GroupID, wantRev[idx])
				}
				fwdTimes[respFwd.Links[idx].GroupID] = respFwd.Links[idx].CreatedAt
				revTimes[respRev.Links[idx].GroupID] = respRev.Links[idx].CreatedAt
			}

			// Verify persisted timestamps match across both responses.
			for _, gID := range wantFwd {
				if !fwdTimes[gID].Equal(revTimes[gID]) {
					t.Fatalf("iteration %d: group %s timestamp mismatch: fwd=%v rev=%v", i, gID, fwdTimes[gID], revTimes[gID])
				}
			}

			// Verify exactly one row per pair exists in DB.
			if cnt := countLinks(subID, schID); cnt != 3 {
				t.Fatalf("iteration %d: expected exactly 3 rows in DB, got %d", i, cnt)
			}
		}
	})

	t.Run("EmptyGroupAndDisabledScheduleReturnNullConfigRaw", func(t *testing.T) {
		assertConfigRawNull := func(label string, body []byte) {
			t.Helper()
			var rawMap map[string]json.RawMessage
			if err := json.Unmarshal(body, &rawMap); err != nil {
				t.Fatalf("%s: failed to unmarshal raw JSON: %v", label, err)
			}
			val, present := rawMap["config-raw"]
			if !present {
				t.Fatalf("%s: expected config-raw field to be present in JSON, body=%s", label, string(body))
			}
			if strings.TrimSpace(string(val)) != "null" {
				t.Fatalf("%s: expected literal config-raw: null, got %s", label, string(val))
			}
		}

		// Case 1: empty group (no devices, no other effective policy) -> initial + retry return "config-raw": null
		sub1 := uuid.New().String()
		sch1 := uuid.New().String()
		emptyGrp := uuid.New().String()
		insertSchedule(sub1, sch1, "Enabled No Device Sch", 1)
		insertGroup(sub1, emptyGrp, "Empty Group", 1)

		st, body := doPost(sub1, sch1, fmt.Sprintf(`{"group_ids":[%q]}`, emptyGrp))
		if st != http.StatusOK {
			t.Fatalf("empty group initial POST failed: %d %s", st, string(body))
		}
		assertConfigRawNull("empty group initial", body)
		var emptyInit models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &emptyInit); err != nil || len(emptyInit.Links) != 1 {
			t.Fatalf("empty group initial: expected 1 link, err=%v body=%s", err, string(body))
		}
		if h := getPolicyHash(sub1); h != "" {
			t.Fatalf("empty group initial: expected empty policy_hash, got %q", h)
		}

		// Retry empty group assignment -> still "config-raw": null, created_at unchanged
		st, body = doPost(sub1, sch1, fmt.Sprintf(`{"group_ids":[%q]}`, emptyGrp))
		if st != http.StatusOK {
			t.Fatalf("empty group retry POST failed: %d %s", st, string(body))
		}
		assertConfigRawNull("empty group retry", body)
		var emptyRetry models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &emptyRetry); err != nil || len(emptyRetry.Links) != 1 {
			t.Fatalf("empty group retry: expected 1 link, err=%v body=%s", err, string(body))
		}
		if !emptyRetry.Links[0].CreatedAt.Equal(emptyInit.Links[0].CreatedAt) {
			t.Errorf("empty group retry: expected created_at preserved (%v), got %v",
				emptyInit.Links[0].CreatedAt, emptyRetry.Links[0].CreatedAt)
		}

		// Case 2: disabled schedule linked to group WITH a device (no other effective policy) -> initial + retry return "config-raw": null
		sub2 := uuid.New().String()
		disabledSch := uuid.New().String()
		grpWithDev := uuid.New().String()
		_, err := dbConn.Pool.Exec(ctx, `
			INSERT INTO pc_schedules (id, subscriber_id, config_index, name, enabled, action_type, target_kind, start_minute, stop_minute, weekdays, created_at, updated_at)
			VALUES ($1, $2, 1, 'Disabled Schedule', false, 'BLOCK', 'INTERNET', 60, 120, ARRAY[0,1,2,3,4,5,6]::smallint[], now(), now())
		`, disabledSch, sub2)
		if err != nil {
			t.Fatalf("failed to insert disabled schedule: %v", err)
		}
		insertGroup(sub2, grpWithDev, "Group With Device", 1)
		insertDevice(sub2, grpWithDev, "00:11:22:33:88:01")

		st, body = doPost(sub2, disabledSch, fmt.Sprintf(`{"group_ids":[%q]}`, grpWithDev))
		if st != http.StatusOK {
			t.Fatalf("disabled schedule initial POST failed: %d %s", st, string(body))
		}
		assertConfigRawNull("disabled schedule initial", body)
		var disInit models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &disInit); err != nil || len(disInit.Links) != 1 {
			t.Fatalf("disabled schedule initial: expected 1 link, err=%v body=%s", err, string(body))
		}
		if h := getPolicyHash(sub2); h != "" {
			t.Fatalf("disabled schedule initial: expected empty policy_hash, got %q", h)
		}

		// Retry disabled schedule assignment -> still "config-raw": null, created_at unchanged
		st, body = doPost(sub2, disabledSch, fmt.Sprintf(`{"group_ids":[%q]}`, grpWithDev))
		if st != http.StatusOK {
			t.Fatalf("disabled schedule retry POST failed: %d %s", st, string(body))
		}
		assertConfigRawNull("disabled schedule retry", body)
		var disRetry models.ScheduleGroupLinkResponse
		if err := json.Unmarshal(body, &disRetry); err != nil || len(disRetry.Links) != 1 {
			t.Fatalf("disabled schedule retry: expected 1 link, err=%v body=%s", err, string(body))
		}
		if !disRetry.Links[0].CreatedAt.Equal(disInit.Links[0].CreatedAt) {
			t.Errorf("disabled schedule retry: expected created_at preserved (%v), got %v",
				disInit.Links[0].CreatedAt, disRetry.Links[0].CreatedAt)
		}
	})
}
