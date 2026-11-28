package sip

func (msg *MessageData) Allow() *AllowHeader { h, _ := msg.GetHeader("Allow").(*AllowHeader); return h }
func (msg *MessageData) Supported() *SupportedHeader {
	h, _ := msg.GetHeader("Supported").(*SupportedHeader)
	return h
}
func (msg *MessageData) Require() *RequireHeader {
	h, _ := msg.GetHeader("Require").(*RequireHeader)
	return h
}
func (msg *MessageData) ProxyRequire() *ProxyRequireHeader {
	h, _ := msg.GetHeader("Proxy-Require").(*ProxyRequireHeader)
	return h
}
func (msg *MessageData) Unsupported() *UnsupportedHeader {
	h, _ := msg.GetHeader("Unsupported").(*UnsupportedHeader)
	return h
}
func (msg *MessageData) UserAgent() *UserAgentHeader {
	h, _ := msg.GetHeader("User-Agent").(*UserAgentHeader)
	return h
}
func (msg *MessageData) Server() *ServerHeader {
	h, _ := msg.GetHeader("Server").(*ServerHeader)
	return h
}
func (msg *MessageData) SessionExpires() *SessionExpiresHeader {
	h, _ := msg.GetHeader("Session-Expires").(*SessionExpiresHeader)
	return h
}
func (msg *MessageData) MinSE() *MinSEHeader {
	h, _ := msg.GetHeader("Min-SE").(*MinSEHeader)
	return h
}
func (msg *MessageData) RSeq() *RSeqHeader { h, _ := msg.GetHeader("RSeq").(*RSeqHeader); return h }
func (msg *MessageData) RAck() *RAckHeader { h, _ := msg.GetHeader("RAck").(*RAckHeader); return h }
func (msg *MessageData) ReasonHeader() *ReasonHeader {
	h, _ := msg.GetHeader("Reason").(*ReasonHeader)
	return h
}
func (msg *MessageData) InfoPackage() *InfoPackageHeader {
	h, _ := msg.GetHeader("Info-Package").(*InfoPackageHeader)
	return h
}
func (msg *MessageData) RecvInfo() *RecvInfoHeader {
	h, _ := msg.GetHeader("Recv-Info").(*RecvInfoHeader)
	return h
}
func (msg *MessageData) ContentDisposition() *ContentDispositionHeader {
	h, _ := msg.GetHeader("Content-Disposition").(*ContentDispositionHeader)
	return h
}
func (msg *MessageData) ContentID() *ContentIDHeader {
	h, _ := msg.GetHeader("Content-ID").(*ContentIDHeader)
	return h
}
func (msg *MessageData) FeatureCaps() *FeatureCapsHeader {
	h, _ := msg.GetHeader("Feature-Caps").(*FeatureCapsHeader)
	return h
}
func (msg *MessageData) SessionID() *SessionIDHeader {
	h, _ := msg.GetHeader("Session-ID").(*SessionIDHeader)
	return h
}
func (msg *MessageData) PAssertedIdentity() *PAssertedIdentityHeader {
	h, _ := msg.GetHeader("P-Asserted-Identity").(*PAssertedIdentityHeader)
	return h
}
func (msg *MessageData) PPreferredIdentity() *PPreferredIdentityHeader {
	h, _ := msg.GetHeader("P-Preferred-Identity").(*PPreferredIdentityHeader)
	return h
}
func (msg *MessageData) PServedUser() *PServedUserHeader {
	h, _ := msg.GetHeader("P-Served-User").(*PServedUserHeader)
	return h
}
func (msg *MessageData) PChargingVector() *PChargingVectorHeader {
	h, _ := msg.GetHeader("P-Charging-Vector").(*PChargingVectorHeader)
	return h
}
func (msg *MessageData) PChargingFunctionAddresses() *PChargingFunctionAddressesHeader {
	h, _ := msg.GetHeader("P-Charging-Function-Addresses").(*PChargingFunctionAddressesHeader)
	return h
}
func (msg *MessageData) PAccessNetworkInfo() *PAccessNetworkInfoHeader {
	h, _ := msg.GetHeader("P-Access-Network-Info").(*PAccessNetworkInfoHeader)
	return h
}
func (msg *MessageData) PVisitedNetworkID() *PVisitedNetworkIDHeader {
	h, _ := msg.GetHeader("P-Visited-Network-ID").(*PVisitedNetworkIDHeader)
	return h
}
func (msg *MessageData) PAssociatedURI() *PAssociatedURIHeader {
	h, _ := msg.GetHeader("P-Associated-URI").(*PAssociatedURIHeader)
	return h
}
func (msg *MessageData) PCalledPartyID() *PCalledPartyIDHeader {
	h, _ := msg.GetHeader("P-Called-Party-ID").(*PCalledPartyIDHeader)
	return h
}
func (msg *MessageData) ServiceRoute() *ServiceRouteHeader {
	h, _ := msg.GetHeader("Service-Route").(*ServiceRouteHeader)
	return h
}
func (msg *MessageData) Path() *PathHeader { h, _ := msg.GetHeader("Path").(*PathHeader); return h }
