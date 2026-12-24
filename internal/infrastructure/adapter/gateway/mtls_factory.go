package gateway

import (
	"time"

	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/mtls"
	legacygw "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// MTLSFactoryAdapter adapts pkg/mtls and firewall.NewMTLSClient for the application cluster service.
type MTLSFactoryAdapter struct{}

// NewMTLSFactoryAdapter constructs an MTLSFactoryAdapter.
func NewMTLSFactoryAdapter() MTLSFactoryAdapter { return MTLSFactoryAdapter{} }

func (MTLSFactoryAdapter) GenerateManagementPKI() (caCert, caKey, clientCert, clientKey []byte, err error) {
	return mtls.GenerateManagementPKI()
}

func (MTLSFactoryAdapter) IssueGatewayServerCert(caCert, caKey []byte, gatewayID string, hosts []string) (certPEM, keyPEM []byte, fp string, expiresAt time.Time, err error) {
	return mtls.IssueGatewayServerCert(caCert, caKey, gatewayID, hosts)
}

func (MTLSFactoryAdapter) BuildMTLS(endpoint string, caCertPEM, clientCertPEM, clientKeyPEM []byte) (gwport.GatewayTransport, error) {
	tlsCfg, err := mtls.ClientTLSConfig(caCertPEM, clientCertPEM, clientKeyPEM, "")
	if err != nil {
		return nil, err
	}
	cli, err := legacygw.NewMTLSClient(endpoint, tlsCfg)
	if err != nil {
		return nil, err
	}
	return NewSocketTransportAdapter(cli), nil
}

func (MTLSFactoryAdapter) AllowedClientCN() string {
	return mtls.DefaultAdminClientCN
}
