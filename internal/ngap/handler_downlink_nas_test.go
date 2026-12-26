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
		oldAMF        *ngapType.AMFName
		wantForward   bool
		wantLocalID   int64
	}{
		{
			name:          "OwningAMFWithIncorrectOldAMF",
			fromOwningAMF: true,
			localID:       77,
			messageID:     77,
			oldAMF:        &ngapType.AMFName{Value: "amf-stale"},
			wantLocalID:   77,
		},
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
			if tt.oldAMF != nil {
				amfB.AMFName = &ngapType.AMFName{Value: "amf-owner"}
				pdu.OldAMF = tt.oldAMF
			}
			fixture.server.HandleDownlinkNASTransport(sender, pdu)

			if tt.wantForward {
				fixture.requireForwarded(t, pdu)
			} else {
				fixture.requireUnchanged(t, tt.wantLocalID)
			}
		})
	}
}

func TestHandleDownlinkNASTransportAMFRedirection(t *testing.T) {
	type redirect struct {
		source, target *n3iwf_context.N3IWFAMF
		pdu            *ngapMessage.DownlinkNASTransport
		ctx            *n3iwf_context.N3IWFContext
		ue             *n3iwf_context.RanUeSharedCtx
	}

	tests := []struct {
		name      string
		localID   int64
		mutate    func(r *redirect)
		connected bool
		accept    bool
	}{
		{name: "AssignedID", localID: 77, accept: true},
		{name: "UnassignedID", localID: n3iwf_context.AmfUeNgapIdUnspecified, accept: true},
		{name: "ConnectedOverTCP", localID: 77, connected: true, accept: true},
		{name: "MissingOwner", localID: 77, mutate: func(r *redirect) { r.ue.AMF = nil }},
		{name: "StaleOwner", localID: 77, mutate: func(r *redirect) {
			r.ctx.DeleteN3iwfAmf("source")
			r.ctx.NewN3iwfAmf("source", nil)
		}},
		{name: "TargetNameUnknown", localID: 77, mutate: func(r *redirect) { r.target.AMFName = nil }},
		{name: "SameNames", localID: 77, mutate: func(r *redirect) { r.target.AMFName.Value = "amf-source" }},
		{name: "ReleaseInProgress", localID: 77, mutate: func(r *redirect) {
			r.ue.UeCtxRelState = n3iwf_context.UeCtxRelStateOngoing
		}},
		{name: "EmptyNASPDU", localID: 77, mutate: func(r *redirect) { r.pdu.NASPDU.Value = []byte{} }},
		{name: "TargetSlotOccupied", localID: 77, mutate: func(r *redirect) {
			r.target.N3iwfRanUeList[downlinkTestRanUeNgapID] = &n3iwf_context.N3IWFRanUe{}
		}},
		{name: "NoOldAMF", localID: 77, mutate: func(r *redirect) { r.pdu.OldAMF = nil }},
		{name: "StaleOldAMF", localID: 77, mutate: func(r *redirect) { r.pdu.OldAMF.Value = "amf-stale" }},
		{name: "EmptyNames", localID: 77, mutate: func(r *redirect) {
			r.source.AMFName.Value = ""
			r.pdu.OldAMF.Value = ""
		}},
		{name: "OwnerNameUnknown", localID: 77, mutate: func(r *redirect) { r.source.AMFName = nil }},
		{name: "TargetNotInPool", localID: 77, mutate: func(r *redirect) {
			// A stale sender: same address and name as the pool entry, different object.
			r.target = &n3iwf_context.N3IWFAMF{SCTPAddr: r.target.SCTPAddr, AMFName: r.target.AMFName}
		}},
		{name: "MissingNASPDU", localID: 77, mutate: func(r *redirect) { r.pdu.NASPDU = nil }},
		{name: "MissingAMFUENGAPID", localID: 77, mutate: func(r *redirect) { r.pdu.AMFUENGAPID = nil }},
		{name: "MissingRANUENGAPID", localID: 77, mutate: func(r *redirect) { r.pdu.RANUENGAPID = nil }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := setupDownlinkTest(t, nil, tt.localID)
			n3iwfCtx := fixture.app.n3iwfCtx

			r := &redirect{
				source: n3iwfCtx.NewN3iwfAmf("source", nil),
				target: n3iwfCtx.NewN3iwfAmf("target", nil),
				pdu:    downlinkTestPDU(91),
				ctx:    n3iwfCtx,
				ue:     fixture.ranUe.GetSharedCtx(),
			}
			r.source.AMFName = &ngapType.AMFName{Value: "amf-source"}
			r.target.AMFName = &ngapType.AMFName{Value: "amf-target"}
			fixture.ranUe.IsNASTCPConnEstablished = tt.connected
			fixture.ranUe.IsNASTCPConnEstablishedComplete = tt.connected
			r.pdu.OldAMF = &ngapType.AMFName{Value: "amf-source"}
			require.True(t, fixture.ranUe.AttachAMF("source"))
			source := r.source
			if tt.mutate != nil {
				tt.mutate(r)
			}

			ueCtx := fixture.ranUe.GetSharedCtx()
			wantOwner := ueCtx.AMF
			wantTargetSlot := r.target.N3iwfRanUeList[downlinkTestRanUeNgapID]

			fixture.server.HandleDownlinkNASTransport(r.target, r.pdu)

			if tt.accept {
				if tt.connected {
					require.Equal(t, 1, fixture.conn.writes)
					require.Equal(t, int64(91), ueCtx.AmfUeNgapId)
				} else {
					fixture.requireForwarded(t, r.pdu)
				}
				require.Same(t, r.target, ueCtx.AMF)
				require.NotContains(t, source.N3iwfRanUeList, downlinkTestRanUeNgapID)
				require.Contains(t, r.target.N3iwfRanUeList, downlinkTestRanUeNgapID)

				// The source AMF no longer owns the UE, even if it knows the new ID.
				writes := fixture.conn.writes
				fixture.server.HandleDownlinkNASTransport(source, downlinkTestPDU(91))
				require.Equal(t, writes, fixture.conn.writes)
				require.Same(t, r.target, ueCtx.AMF)
				require.Equal(t, int64(91), ueCtx.AmfUeNgapId)
				require.Empty(t, fixture.app.mockIkeEvtCh.GetRcvChan())
			} else {
				fixture.requireUnchanged(t, tt.localID)
				require.True(t, ueCtx.AMF == wantOwner)
				require.Contains(t, source.N3iwfRanUeList, downlinkTestRanUeNgapID)
				require.True(t, r.target.N3iwfRanUeList[downlinkTestRanUeNgapID] == wantTargetSlot)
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
