package ngap

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	n3iwf_context "github.com/free5gc/n3iwf/internal/context"
	"github.com/free5gc/n3iwf/pkg/factory"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
)

type countingConn struct {
	net.Conn
	writes int
}

func (c *countingConn) Write(b []byte) (int, error) {
	c.writes++
	return len(b), nil
}

const (
	downlinkTestRanUeNgapID int64  = 42
	downlinkTestSPI         uint64 = 0x1234
)

var downlinkTestNASPDU = []byte{0x7e, 0x00, 0x41}

type downlinkTestFixture struct {
	server       *Server
	app          *n3iwfTestApp
	ranUe        *n3iwf_context.N3IWFRanUe
	conn         *countingConn
	ambrBefore   *ngapType.UEAggregateMaximumBitRate
	nssaiBefore  *ngapType.AllowedNSSAI
	cachedBefore []byte
}

func setupDownlinkTest(
	t *testing.T,
	owner *n3iwf_context.N3IWFAMF,
	localAmfUeNgapID int64,
) *downlinkTestFixture {
	t.Helper()

	app, err := NewN3iwfTestApp(&factory.Config{})
	require.NoError(t, err)
	t.Cleanup(app.cancel)

	server, err := NewServer(app)
	require.NoError(t, err)

	ranUe := app.n3iwfCtx.NewN3iwfRanUe()
	require.NotNil(t, ranUe)

	ueCtx := ranUe.GetSharedCtx()
	app.n3iwfCtx.RANUePool.Delete(ueCtx.RanUeNgapId)
	ueCtx.RanUeNgapId = downlinkTestRanUeNgapID
	app.n3iwfCtx.RANUePool.Store(downlinkTestRanUeNgapID, ranUe)
	app.n3iwfCtx.IkeSpiNgapIdMapping(downlinkTestSPI, downlinkTestRanUeNgapID)

	ueCtx.AMF = owner
	ueCtx.AmfUeNgapId = localAmfUeNgapID
	ueCtx.IndexToRfsp = 7

	fixture := &downlinkTestFixture{
		server:       server,
		app:          app,
		ranUe:        ranUe,
		conn:         &countingConn{},
		ambrBefore:   &ngapType.UEAggregateMaximumBitRate{},
		nssaiBefore:  &ngapType.AllowedNSSAI{},
		cachedBefore: []byte("cached"),
	}
	ueCtx.Ambr = fixture.ambrBefore
	ueCtx.AllowedNssai = fixture.nssaiBefore
	ranUe.TemporaryCachedNASMessage = fixture.cachedBefore
	ranUe.TCPConnection = fixture.conn

	return fixture
}

func downlinkTestPDU(amfUeNgapID int64) *ngapMessage.DownlinkNASTransport {
	return &ngapMessage.DownlinkNASTransport{
		AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfUeNgapID},
		RANUENGAPID: &ngapType.RANUENGAPID{Value: downlinkTestRanUeNgapID},
		NASPDU:      &ngapType.NASPDU{Value: downlinkTestNASPDU},
		IndexToRFSP: &ngapType.IndexToRFSP{Value: 9},
		UEAggregateMaximumBitRate: &ngapType.UEAggregateMaximumBitRate{
			UEAggregateMaximumBitRateDL: &ngapType.BitRate{Value: 1000000},
			UEAggregateMaximumBitRateUL: &ngapType.BitRate{Value: 500000},
		},
		AllowedNSSAI: &ngapType.AllowedNSSAI{},
	}
}

func (f *downlinkTestFixture) requireUnchanged(t *testing.T, wantAmfUeNgapID int64) {
	t.Helper()

	ueCtx := f.ranUe.GetSharedCtx()
	require.Equal(t, wantAmfUeNgapID, ueCtx.AmfUeNgapId)
	require.Equal(t, int64(7), ueCtx.IndexToRfsp)
	require.Same(t, f.ambrBefore, ueCtx.Ambr)
	require.Same(t, f.nssaiBefore, ueCtx.AllowedNssai)
	require.Equal(t, f.cachedBefore, f.ranUe.TemporaryCachedNASMessage)
	require.Zero(t, f.conn.writes)

	select {
	case event := <-f.app.mockIkeEvtCh.GetRcvChan():
		t.Fatalf("unexpected IKE event: %T", event)
	default:
	}
}

func (f *downlinkTestFixture) requireForwarded(t *testing.T, pdu *ngapMessage.DownlinkNASTransport) {
	t.Helper()

	ueCtx := f.ranUe.GetSharedCtx()
	require.Equal(t, pdu.AMFUENGAPID.Value, ueCtx.AmfUeNgapId)
	require.Equal(t, int64(9), ueCtx.IndexToRfsp)
	require.Same(t, pdu.UEAggregateMaximumBitRate, ueCtx.Ambr)
	require.Same(t, pdu.AllowedNSSAI, ueCtx.AllowedNssai)
	require.Equal(t, f.cachedBefore, f.ranUe.TemporaryCachedNASMessage)

	select {
	case event := <-f.app.mockIkeEvtCh.GetRcvChan():
		require.Equal(t, &n3iwf_context.SendEAPNASMsgEvt{
			LocalSPI: downlinkTestSPI,
			NasPDU:   downlinkTestNASPDU,
		}, event)
	default:
		t.Fatal("missing SendEAPNASMsg event")
	}
}

func TestHandleDownlinkNASTransportOwningAMF(t *testing.T) {
	unspecified := n3iwf_context.AmfUeNgapIdUnspecified

	tests := []struct {
		name          string
		fromOwningAMF bool
		ownerNil      bool
		localID       int64
		messageID     int64
		wantForward   bool
		wantLocalID   int64
	}{
		{
			name:        "NonOwningAMFAdoptsUnassignedUE",
			localID:     unspecified,
			messageID:   91,
			wantLocalID: unspecified,
		},
		{
			name:        "NonOwningAMFWithCollidingID",
			localID:     77,
			messageID:   77,
			wantLocalID: 77,
		},
		{
			name:          "OwningAMFAdoptsUnassignedUE",
			fromOwningAMF: true,
			localID:       unspecified,
			messageID:     77,
			wantForward:   true,
			wantLocalID:   77,
		},
		{
			name:          "OwningAMFWithMatchingID",
			fromOwningAMF: true,
			localID:       77,
			messageID:     77,
			wantForward:   true,
			wantLocalID:   77,
		},
		{
			name:          "OwningAMFWithMismatchedID",
			fromOwningAMF: true,
			localID:       77,
			messageID:     91,
			wantLocalID:   77,
		},
		{
			name:          "OwningAMFUnset",
			fromOwningAMF: true,
			ownerNil:      true,
			localID:       unspecified,
			messageID:     77,
			wantLocalID:   unspecified,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			amfA := &n3iwf_context.N3IWFAMF{}
			amfB := &n3iwf_context.N3IWFAMF{}

			owner := amfB
			if tt.ownerNil {
				owner = nil
			}

			fixture := setupDownlinkTest(t, owner, tt.localID)

			sender := amfA
			if tt.fromOwningAMF {
				sender = amfB
			}

			pdu := downlinkTestPDU(tt.messageID)
			fixture.server.HandleDownlinkNASTransport(sender, pdu)

			if tt.wantForward {
				fixture.requireForwarded(t, pdu)
			} else {
				fixture.requireUnchanged(t, tt.wantLocalID)
			}
		})
	}
}

func TestHandleDownlinkNASTransportOwningAMFOverTCP(t *testing.T) {
	tests := []struct {
		name          string
		fromOwningAMF bool
		wantWrites    int
	}{
		{name: "NonOwningAMF", wantWrites: 0},
		{name: "OwningAMF", fromOwningAMF: true, wantWrites: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			amfA := &n3iwf_context.N3IWFAMF{}
			amfB := &n3iwf_context.N3IWFAMF{}

			fixture := setupDownlinkTest(t, amfB, 77)
			fixture.ranUe.IsNASTCPConnEstablished = true
			fixture.ranUe.IsNASTCPConnEstablishedComplete = true

			sender := amfA
			if tt.fromOwningAMF {
				sender = amfB
			}

			fixture.server.HandleDownlinkNASTransport(sender, downlinkTestPDU(77))

			require.Equal(t, tt.wantWrites, fixture.conn.writes)
			require.Equal(t, fixture.cachedBefore, fixture.ranUe.TemporaryCachedNASMessage)

			select {
			case event := <-fixture.app.mockIkeEvtCh.GetRcvChan():
				t.Fatalf("unexpected IKE event: %T", event)
			default:
			}
		})
	}
}
