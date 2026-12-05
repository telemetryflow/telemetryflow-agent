// Flare section: a secret-free inventory of configured collectors and
// integrations. Offline-capable — it reads the parsed config only, never the
// network, so it is useful even when the agent will not start.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
)

// inventoryItem is one configured collector or integration and whether it is
// enabled. No credential-bearing field is ever included — only the name (from
// the mapstructure tag) and the enabled flag.
type inventoryItem struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// inventory is the integrations section payload.
type inventory struct {
	Collectors          []inventoryItem `json:"collectors"`
	Integrations        []inventoryItem `json:"integrations"`
	CustomIntegrations  int             `json:"custom_integrations"`
	EnabledCollectors   int             `json:"enabled_collectors"`
	EnabledIntegrations int             `json:"enabled_integrations"`
}

// collectIntegrations writes inventory.json: the configured collectors and
// integrations with their enabled flags. It reflects over the config structs so
// new collectors/integrations appear automatically without touching this code.
func (b *Builder) collectIntegrations(_ context.Context, w *sectionWriter) error {
	if b.cfg == nil {
		w.Note("no config loaded; cannot enumerate collectors/integrations")
		return nil
	}

	inv := inventory{
		Collectors:         enabledInventory(b.cfg.Collector),
		Integrations:       enabledInventory(b.cfg.Integrations),
		CustomIntegrations: len(b.cfg.Integrations.Custom),
	}
	for _, c := range inv.Collectors {
		if c.Enabled {
			inv.EnabledCollectors++
		}
	}
	for _, i := range inv.Integrations {
		if i.Enabled {
			inv.EnabledIntegrations++
		}
	}

	buf, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal inventory: %w", err)
	}
	return w.File("inventory.json", KindJSON, "config", buf)
}

// enabledInventory reflects over a struct whose fields are per-collector or
// per-integration config structs, each of which may carry an `Enabled bool`
// field. It returns one item per such field, named by its mapstructure tag.
// Fields that are not structs, or structs without an `Enabled bool`, are
// skipped (e.g. the `custom` slice, which is counted separately). Items are
// sorted by name for deterministic, diff-friendly output.
func enabledInventory(v any) []inventoryItem {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil
	}
	rt := rv.Type()

	items := make([]inventoryItem, 0, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		field := rv.Field(i)
		if field.Kind() != reflect.Struct {
			continue
		}
		en := field.FieldByName("Enabled")
		if !en.IsValid() || en.Kind() != reflect.Bool {
			continue
		}
		name := rt.Field(i).Tag.Get("mapstructure")
		if name == "" {
			name = rt.Field(i).Name
		}
		items = append(items, inventoryItem{Name: name, Enabled: en.Bool()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items
}
