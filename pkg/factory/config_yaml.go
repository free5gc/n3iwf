package factory

import (
	"fmt"

	"github.com/free5gc/n3iwf/internal/logger"
)

func resolvePlmnID(current, legacy *PLMNID) (*PLMNID, error) {
	if legacy == nil {
		return current, nil
	}
	if current != nil && *current != *legacy {
		return nil, fmt.Errorf("plmnID conflicts with plmnId")
	}
	logger.CfgLog.Warn("plmnID is deprecated; use plmnId")
	if current != nil {
		return current, nil
	}
	return legacy, nil
}

func (g *GlobalN3IWFID) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain GlobalN3IWFID
	var raw struct {
		plain  `yaml:",inline"`
		Legacy *PLMNID `yaml:"plmnID"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	id, err := resolvePlmnID(raw.PLMNID, raw.Legacy)
	if err != nil {
		return err
	}
	raw.PLMNID = id
	*g = GlobalN3IWFID(raw.plain)
	return nil
}

func (b *BroadcastPLMNItem) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain BroadcastPLMNItem
	var raw struct {
		plain  `yaml:",inline"`
		Legacy *PLMNID `yaml:"plmnID"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	id, err := resolvePlmnID(raw.PLMNID, raw.Legacy)
	if err != nil {
		return err
	}
	raw.PLMNID = id
	*b = BroadcastPLMNItem(raw.plain)
	return nil
}
