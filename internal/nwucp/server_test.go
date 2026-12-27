package nwucp

import (
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
)

type eventRecorder struct {
	n3iwf
	events []n3iwf_context.NgapEvt
}

func (r *eventRecorder) SendNgapEvt(evt n3iwf_context.NgapEvt) {
	r.events = append(r.events, evt)
}

func TestServeConnQueuesUplinkNASInOrder(t *testing.T) {
	app := &eventRecorder{}
	s, err := NewServer(app)
	require.NoError(t, err)
	server, client := net.Pipe()
	ue := &n3iwf_context.N3IWFRanUe{}
	ue.RanUeNgapId = 42
	ue.TCPConnection = server

	var wg sync.WaitGroup
	wg.Add(1)
	go s.serveConn(ue, server, &wg)

	// Two complete frames followed by a truncated frame.
	_, err = client.Write([]byte{0, 3, 0x7e, 0, 0x41, 0, 3, 0x7e, 0, 0x5c, 0, 2, 0x7e})
	require.NoError(t, err)
	require.NoError(t, client.Close())
	wg.Wait()

	require.Equal(t, []n3iwf_context.NgapEvt{
		n3iwf_context.NewSendUplinkNASTransportEvt(42, []byte{0x7e, 0, 0x41}),
		n3iwf_context.NewSendUplinkNASTransportEvt(42, []byte{0x7e, 0, 0x5c}),
	}, app.events)
}
