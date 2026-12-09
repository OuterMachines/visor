package visor

const (
	pollError   = 0x0008
	pollHangup  = 0x0010
	pollInvalid = 0x0020
)

type pollDescriptor struct {
	fd      int32
	events  int16
	revents int16
}
