package gosip

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"

	"github.com/gomaja/go-sip/sip"
)

// InfoPackageRegistry lists the packages this application can receive (RFC 6086 §5).
// Its zero value is ready for use, including concurrent registration and lookup.
type InfoPackageRegistry struct {
	mu       sync.RWMutex
	packages map[string]struct{}
}

func (r *InfoPackageRegistry) Register(name string) error {
	h := &sip.InfoPackageHeader{Package: sip.InfoPackage{Name: name}}
	if err := h.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.packages == nil {
		r.packages = make(map[string]struct{})
	}
	r.packages[strings.ToLower(name)] = struct{}{}
	return nil
}
func (r *InfoPackageRegistry) Supports(name string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.packages[strings.ToLower(name)]
	return ok
}
func (r *InfoPackageRegistry) RecvInfo() *sip.RecvInfoHeader {
	h := &sip.RecvInfoHeader{}
	if r == nil {
		return h
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.packages))
	for name := range r.packages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h.Packages = append(h.Packages, sip.InfoPackage{Name: name})
	}
	return h
}
func (d *Dialog) SetInfoPackages(registry *InfoPackageRegistry) {
	d.infoMu.Lock()
	d.infoPackages = registry
	d.infoMu.Unlock()
}
func (d *Dialog) RecvInfo() *sip.RecvInfoHeader {
	d.infoMu.Lock()
	r := d.infoPackages
	d.infoMu.Unlock()
	return r.RecvInfo()
}

// ReadRecvInfo records an explicitly supplied advertisement; absence preserves
// the preceding advertisement (RFC 6086 §§5.2-5.3).
func (d *Dialog) ReadRecvInfo(headers []sip.Header) {
	var advertised bool
	packages := make(map[string]struct{})
	for _, h := range headers {
		if !strings.EqualFold(h.Name(), "Recv-Info") {
			continue
		}
		advertised = true
		if typed, ok := h.(*sip.RecvInfoHeader); ok {
			for _, p := range typed.Packages {
				packages[strings.ToLower(p.Name)] = struct{}{}
			}
			continue
		}
		for _, part := range strings.Split(h.Value(), ",") {
			name := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
			if name != "" {
				packages[strings.ToLower(name)] = struct{}{}
			}
		}
	}
	if advertised {
		d.infoMu.Lock()
		d.remoteInfo = packages
		d.infoMu.Unlock()
	}
}
func (d *Dialog) infoRequest(pkg, contentType string, body []byte, headers []sip.Header) (*sip.Request, error) {
	d.infoMu.Lock()
	_, supported := d.remoteInfo[strings.ToLower(pkg)]
	d.infoMu.Unlock()
	if !supported {
		return nil, errors.New("peer has not advertised INFO package")
	}
	packageHeader := &sip.InfoPackageHeader{Package: sip.InfoPackage{Name: pkg}}
	if err := packageHeader.Validate(); err != nil {
		return nil, err
	}
	if err := validBodyType(contentType, body); err != nil {
		return nil, err
	}
	req := methodRequest(sip.INFO, contentType, body, headers)
	for req.RemoveHeader("Info-Package") {
	}
	for req.RemoveHeader("Content-Disposition") {
	}
	req.AppendHeader(&sip.InfoPackageHeader{Package: sip.InfoPackage{Name: pkg}})
	req.AppendHeader(&sip.ContentDispositionHeader{Type: "Info-Package"})
	return req, nil
}
func methodRequest(method sip.RequestMethod, contentType string, body []byte, headers []sip.Header) *sip.Request {
	req := sip.NewRequest(method, sip.Uri{})
	req.SetBody(body)
	for _, h := range headers {
		req.AppendHeader(sip.HeaderClone(h))
	}
	if contentType != "" {
		for req.RemoveHeader("Content-Type") {
		}
		req.AppendHeader(sip.NewHeader("Content-Type", contentType))
	}
	return req
}
func (s *DialogClientSession) SendInfo(ctx context.Context, pkg, contentType string, body []byte, headers ...sip.Header) (*sip.Response, error) {
	req, err := s.infoRequest(pkg, contentType, body, headers)
	if err != nil {
		return nil, err
	}
	return s.Do(ctx, req)
}
func (s *DialogServerSession) SendInfo(ctx context.Context, pkg, contentType string, body []byte, headers ...sip.Header) (*sip.Response, error) {
	req, err := s.infoRequest(pkg, contentType, body, headers)
	if err != nil {
		return nil, err
	}
	return s.Do(ctx, req)
}

// ReadInfo validates the package and sends the RFC 6086 §4.2.2 rejection.
// A supported INFO is left for the application's package handler to answer.
func (d *Dialog) ReadInfo(req *sip.Request, tx sip.ServerTransaction) error {
	if err := d.matchMethodDialog(req, tx); err != nil {
		return err
	}
	if req.Method != sip.INFO {
		return rejectMethod(req, tx, 400, "Bad Request")
	}
	if err := d.ReadRequest(req, tx); err != nil {
		return err
	}
	fields := req.GetHeaders("Info-Package")
	if len(fields) == 0 {
		return nil
	} // Legacy INFO (RFC 6086 §4.1).
	if len(fields) != 1 || strings.ContainsAny(fields[0].Value(), "\r\n") {
		return rejectMethod(req, tx, 400, "Bad Request")
	}
	parsed, _, err := sip.NewParser().ParseHeaders([]byte("INFO sip:peer SIP/2.0\r\nInfo-Package: "+fields[0].Value()+"\r\nContent-Length: 0\r\n\r\n"), false)
	if err != nil {
		return rejectMethod(req, tx, 400, "Bad Request")
	}
	pkg := parsed.InfoPackage()
	if pkg == nil || pkg.Validate() != nil {
		return rejectMethod(req, tx, 400, "Bad Request")
	}
	d.infoMu.Lock()
	registry := d.infoPackages
	d.infoMu.Unlock()
	if !registry.Supports(pkg.Package.Name) {
		res := sip.NewResponseFromRequest(req, 469, "Bad Info Package", nil)
		res.AppendHeader(d.RecvInfo())
		return errors.Join(errors.New("unsupported INFO package"), tx.Respond(res))
	}
	if len(req.Body()) > 0 {
		disposition := req.GetHeaders("Content-Disposition")
		if len(disposition) != 1 || !strings.EqualFold(strings.TrimSpace(strings.SplitN(disposition[0].Value(), ";", 2)[0]), "Info-Package") {
			return rejectMethod(req, tx, 400, "Bad Request")
		}
	}
	return nil
}
func (s *DialogServerCache) ReadInfo(req *sip.Request, tx sip.ServerTransaction) error {
	d, err := s.MatchDialogRequest(req)
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil)))
	}
	return d.ReadInfo(req, tx)
}
func (c *DialogClientCache) ReadInfo(req *sip.Request, tx sip.ServerTransaction) error {
	d, err := c.MatchRequestDialog(req)
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil)))
	}
	return d.ReadInfo(req, tx)
}

// Update refreshes early or confirmed dialogs (RFC 3311 §§5.1-5.3). Successful
// target refreshes and 491 retries are applied by the common dialog request path.
func (s *DialogClientSession) Update(ctx context.Context, body []byte, headers ...sip.Header) (*sip.Response, error) {
	return s.Do(ctx, methodRequest(sip.UPDATE, "", body, headers))
}
func (s *DialogServerSession) Update(ctx context.Context, body []byte, headers ...sip.Header) (*sip.Response, error) {
	return s.Do(ctx, methodRequest(sip.UPDATE, "", body, headers))
}
func (d *Dialog) readUpdate(req *sip.Request, tx sip.ServerTransaction, handlers ...func(*sip.Request) (*sip.Response, error)) error {
	if req.Method != sip.UPDATE {
		return errors.New("expected UPDATE")
	}
	if err := d.matchMethodDialog(req, tx); err != nil {
		return err
	}
	if err := d.ReadRequest(req, tx); err != nil {
		return err
	}
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	if len(handlers) > 0 && handlers[0] != nil {
		answer, err := handlers[0](req)
		if err != nil {
			return err
		}
		if answer == nil {
			return errors.New("UPDATE handler returned no response")
		}
		res = answer
	} else if len(req.Body()) > 0 {
		res = sip.NewResponseFromRequest(req, 488, "Not Acceptable Here", nil)
	}
	if res.IsSuccess() && res.Contact() == nil {
		d.targetMu.Lock()
		if d.localTarget != nil {
			res.AppendHeader(&sip.ContactHeader{Address: *d.localTarget.Clone()})
		}
		d.targetMu.Unlock()
	}
	res.AppendHeader(d.RecvInfo())
	return d.RespondRequest(req, tx, res)
}
func (s *DialogServerSession) ReadUpdate(req *sip.Request, tx sip.ServerTransaction) error {
	if s.ua != nil {
		return s.readUpdate(req, tx, updateHandler(&s.Dialog, s.ua))
	}
	return s.readUpdate(req, tx)
}
func (s *DialogClientSession) ReadUpdate(req *sip.Request, tx sip.ServerTransaction) error {
	if s.UA != nil {
		return s.readUpdate(req, tx, updateHandler(&s.Dialog, s.UA))
	}
	return s.readUpdate(req, tx)
}
func (s *DialogServerCache) ReadUpdate(req *sip.Request, tx sip.ServerTransaction) error {
	d, err := s.MatchDialogRequest(req)
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil)))
	}
	return d.ReadUpdate(req, tx)
}
func (c *DialogClientCache) ReadUpdate(req *sip.Request, tx sip.ServerTransaction) error {
	d, err := c.MatchRequestDialog(req)
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil)))
	}
	return d.ReadUpdate(req, tx)
}

// SendMessage sends an out-of-dialog MESSAGE (RFC 3428 §§4,6).
func (c *Client) SendMessage(ctx context.Context, recipient sip.Uri, contentType string, body []byte, opts ...ClientRequestOption) (*sip.Response, error) {
	if err := validBodyType(contentType, body); err != nil {
		return nil, err
	}
	req := methodRequest(sip.MESSAGE, contentType, body, nil)
	req.Recipient = *recipient.Clone()
	res, err := c.Do(ctx, req, opts...)
	return messageResult(res, err)
}
func messageResult(res *sip.Response, err error) (*sip.Response, error) {
	if err != nil {
		return res, err
	}
	if res.StatusCode != 200 && res.StatusCode != 202 {
		return res, &ErrDialogResponse{Res: res}
	}
	return res, nil
}
func (s *DialogClientSession) SendMessage(ctx context.Context, contentType string, body []byte, headers ...sip.Header) (*sip.Response, error) {
	if err := validBodyType(contentType, body); err != nil {
		return nil, err
	}
	res, err := s.Do(ctx, methodRequest(sip.MESSAGE, contentType, body, headers))
	return messageResult(res, err)
}
func (s *DialogServerSession) SendMessage(ctx context.Context, contentType string, body []byte, headers ...sip.Header) (*sip.Response, error) {
	if err := validBodyType(contentType, body); err != nil {
		return nil, err
	}
	res, err := s.Do(ctx, methodRequest(sip.MESSAGE, contentType, body, headers))
	return messageResult(res, err)
}

// RFC 3261 §12.2.2 requires a matching dialog before applying a request.
func (d *Dialog) matchMethodDialog(req *sip.Request, tx sip.ServerTransaction) error {
	if d.ID == "" {
		return nil
	}
	uas, e1 := sip.DialogIDFromRequestUAS(req)
	uac, e2 := sip.DialogIDFromRequestUAC(req)
	if (e1 == nil && uas == d.ID) || (e2 == nil && uac == d.ID) {
		return nil
	}
	return rejectMethod(req, tx, 481, "Call/Transaction Does Not Exist")
}
func rejectMethod(req *sip.Request, tx sip.ServerTransaction, status int, reason string) error {
	return errors.Join(errors.New(reason), tx.Respond(sip.NewResponseFromRequest(req, status, reason, nil)))
}
func validBodyType(contentType string, body []byte) error {
	if strings.ContainsAny(contentType, "\r\n") || (len(body) > 0 && contentType == "") {
		return errors.New("invalid Content-Type")
	}
	return nil
}

func updateHandler(d *Dialog, ua *DialogUA) func(*sip.Request) (*sip.Response, error) {
	return func(req *sip.Request) (*sip.Response, error) {
		var res *sip.Response
		if ua.UpdateHandler != nil {
			var err error
			res, err = ua.UpdateHandler(req)
			if err != nil {
				return nil, err
			}
			if res == nil {
				return nil, errors.New("UPDATE handler returned no response")
			}
		} else {
			status, reason := 200, "OK"
			if len(req.Body()) > 0 {
				status, reason = 488, "Not Acceptable Here"
			}
			res = sip.NewResponseFromRequest(req, status, reason, nil)
		}
		if res.IsSuccess() && res.Contact() == nil {
			contact := ua.ContactHDR.Clone()
			d.targetMu.Lock()
			if d.localTarget != nil {
				contact.Address = *d.localTarget.Clone()
			}
			d.targetMu.Unlock()
			if contact.Address.Host != "" {
				res.AppendHeader(contact)
			}
		}
		return res, nil
	}
}
