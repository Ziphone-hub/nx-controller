package registry

import "context"

type WireGuardPeer struct {
	Address            string
	PublicKey          string
	Blocked            bool
	PreviousPublicKeys []string
}

// WireGuardPeers returns the current peers in address order. Blocked devices
// retain their WireGuard tunnel and are included in the result.
func (s *Store) WireGuardPeers(ctx context.Context) ([]WireGuardPeer, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT address_offset, public_key, blocked
		FROM devices ORDER BY address_offset
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	peers := make([]WireGuardPeer, 0)
	for rows.Next() {
		var offset int
		var peer WireGuardPeer
		if err := rows.Scan(&offset, &peer.PublicKey, &peer.Blocked); err != nil {
			return nil, err
		}
		peer.Address = vpnAddress(offset)
		peers = append(peers, peer)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return peers, nil
}
