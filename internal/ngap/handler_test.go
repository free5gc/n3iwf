package ngap

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/n3iwf/internal/ike"
	"github.com/free5gc/n3iwf/pkg/factory"
	"github.com/free5gc/ngap/aper"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	ngap_metrics "github.com/free5gc/util/metrics/ngap"
	metrics_utils "github.com/free5gc/util/metrics/utils"
)

func TestUEContextModificationRequest(t *testing.T) {
	// Metrics can only be enabled globally, so keep their state in a separate process.
	const metricsChildEnv = "N3IWF_TEST_UE_CONTEXT_MODIFICATION_METRICS"
	if os.Getenv(metricsChildEnv) != "1" {
		executable, err := os.Executable()
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable,
			"-test.run=^TestUEContextModificationRequest$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), metricsChildEnv+"=1")
		output, err := cmd.CombinedOutput()
		t.Logf("Metrics subprocess output:\n%s", output)
		require.NoError(t, err)
		return
	}

	ngap_metrics.GetNgapHandlerMetrics("n3iwf_test")
	ngap_metrics.EnableNgapMetrics()
	readReceivedCounter := func(t *testing.T, status string) float64 {
		t.Helper()
		value, err := metrics_utils.GetCounterVecValue("UEContextModificationRequest",
			ngap_metrics.MsgRcvCounter, prometheus.Labels{
				ngap_metrics.NAME_LABEL:   ngap_metrics.UE_CONTEXT_MODIFICATION_REQUEST,
				ngap_metrics.STATUS_LABEL: status,
				ngap_metrics.CAUSE_LABEL:  "",
			})
		require.NoError(t, err)
		return value
	}

	tests := []struct {
		name        string
		keyPresent  bool
		mapping     bool
		wantSuccess bool
	}{
		{name: "SecurityKeyAbsentWithMapping", mapping: true, wantSuccess: true},
		{name: "SecurityKeyPresentWithMapping", keyPresent: true, mapping: true, wantSuccess: true},
		{name: "SecurityKeyAbsentWithoutMapping", wantSuccess: true},
		{name: "SecurityKeyPresentWithoutMapping", keyPresent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, err := NewN3iwfTestApp(&factory.Config{})
			require.NoError(t, err)
			t.Cleanup(app.cancel)
			server, err := NewServer(app)
			require.NoError(t, err)

			ranUe := app.n3iwfCtx.NewN3iwfRanUe()
			require.NotNil(t, ranUe)
			ueCtx := ranUe.GetSharedCtx()
			ueCtx.AmfUeNgapId = 1
			const spi uint64 = 0x1234
			if tt.mapping {
				app.n3iwfCtx.IkeSpiNgapIdMapping(spi, ueCtx.RanUeNgapId)
			}
			pdu := &ngapMessage.UEContextModificationRequest{
				AMFUENGAPID:    &ngapType.AMFUENGAPID{Value: 1},
				RANUENGAPID:    &ngapType.RANUENGAPID{Value: ueCtx.RanUeNgapId},
				NewAMFUENGAPID: &ngapType.AMFUENGAPID{Value: 2},
				UEAggregateMaximumBitRate: &ngapType.UEAggregateMaximumBitRate{
					UEAggregateMaximumBitRateDL: &ngapType.BitRate{Value: 1000000},
					UEAggregateMaximumBitRateUL: &ngapType.BitRate{Value: 500000},
				},
				UESecurityCapabilities: &ngapType.UESecurityCapabilities{
					NRencryptionAlgorithms: &ngapType.NRencryptionAlgorithms{
						Value: aper.BitString{Bytes: []byte{0x80, 0}, BitLength: 16},
					},
				},
				IndexToRFSP: &ngapType.IndexToRFSP{Value: 10},
			}
			key := bytes.Repeat([]byte{0xab}, 32)
			if tt.keyPresent {
				pdu.SecurityKey = &ngapType.SecurityKey{
					Value: aper.BitString{Bytes: key, BitLength: 256},
				}
			}

			successBefore := readReceivedCounter(t, metrics_utils.SuccessMetric)
			failureBefore := readReceivedCounter(t, metrics_utils.FailureMetric)
			// Leave ueCtx.AMF nil so Response sending safely returns without an SCTP connection.
			require.NotPanics(t, func() {
				server.HandleUEContextModificationRequest(&n3iwf_context.N3IWFAMF{}, pdu)
			})
			require.Equal(t, int64(2), ueCtx.AmfUeNgapId)
			require.Equal(t, pdu.UEAggregateMaximumBitRate, ueCtx.Ambr)
			require.Equal(t, pdu.UESecurityCapabilities, ueCtx.SecurityCapabilities)
			require.Equal(t, int64(10), ueCtx.IndexToRfsp)

			events := app.mockIkeEvtCh.GetRcvChan()
			if tt.keyPresent && tt.mapping {
				select {
				case event := <-events:
					require.IsType(t, &n3iwf_context.IKEContextUpdateEvt{}, event)
					require.Equal(t, n3iwf_context.IKEContextUpdate, event.Type())
					require.Equal(t, &n3iwf_context.IKEContextUpdateEvt{LocalSPI: spi, Kn3iwf: key}, event)
				default:
					t.Fatal("missing IKE context update event")
				}
			}
			select {
			case event := <-events:
				t.Fatalf("unexpected IKE event: %T", event)
			default:
			}

			var successDelta, failureDelta float64
			if tt.wantSuccess {
				successDelta = 1
			} else {
				failureDelta = 1
			}
			require.Equal(t, successDelta, readReceivedCounter(t, metrics_utils.SuccessMetric)-successBefore)
			require.Equal(t, failureDelta, readReceivedCounter(t, metrics_utils.FailureMetric)-failureBefore)
		})
	}
}

func TestReleaseIkeUeAndRanUe(t *testing.T) {
	n3iwf, err := NewN3iwfTestApp(&factory.Config{})
	require.NoError(t, err)

	n3iwf.ngapServer, err = NewServer(n3iwf)
	require.NoError(t, err)

	n3iwf.ikeServer, err = ike.NewServer(n3iwf)
	require.NoError(t, err)

	n3iwfCtx := n3iwf.n3iwfCtx
	ranUe := &n3iwf_context.N3IWFRanUe{
		RanUeSharedCtx: n3iwf_context.RanUeSharedCtx{
			N3iwfCtx: n3iwfCtx,
		},
	}

	ranUeNgapId := int64(0x1234567890ABCDEF)
	spi := uint64(123)
	ranUe.RanUeNgapId = ranUeNgapId
	n3iwfCtx.RANUePool.Store(ranUeNgapId, ranUe)
	n3iwfCtx.NGAPIdToIKESPI.Store(ranUeNgapId, spi)
	n3iwfCtx.IKESPIToNGAPId.Store(spi, ranUeNgapId)

	stopCh := make(chan struct{})
	rcvIkeEvtCh := n3iwf.mockIkeEvtCh.GetRcvChan()

	go func() {
		for {
			select {
			case <-stopCh:
				return
			case rcvEvt := <-rcvIkeEvtCh:
				if rcvEvt.Type() != n3iwf_context.IKEDeleteRequest {
					t.Errorf("Receive Wrong Event")
				}
			}
		}
	}()

	err = n3iwf.ngapServer.releaseIkeUeAndRanUe(ranUe)
	require.NoError(t, err)

	_, ok := n3iwfCtx.RANUePool.Load(ranUeNgapId)
	if ok {
		t.Errorf("RanUe doesn't get remove")
	}

	stopCh <- struct{}{}
	n3iwf.ngapServer.Stop()
}
