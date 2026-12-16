package tacacs

import "fmt"

// String renders authorization statuses for logs and CLI output.
func (s AuthorStatus) String() string {
	switch s {
	case AuthorStatusPassAdd:
		return "PASS_ADD"
	case AuthorStatusPassRepl:
		return "PASS_REPL"
	case AuthorStatusFail:
		return "FAIL"
	case AuthorStatusError:
		return "ERROR"
	case AuthorStatusFollow:
		return "FOLLOW"
	default:
		return fmt.Sprintf("STATUS(%d)", byte(s))
	}
}

// String renders accounting statuses.
func (s AcctStatus) String() string {
	switch s {
	case AcctStatusSuccess:
		return "SUCCESS"
	case AcctStatusError:
		return "ERROR"
	case AcctStatusFail:
		return "FAIL"
	default:
		return fmt.Sprintf("STATUS(%d)", byte(s))
	}
}

// String renders authentication statuses.
func (s AuthenStatus) String() string {
	switch s {
	case AuthenStatusPass:
		return "PASS"
	case AuthenStatusFail:
		return "FAIL"
	case AuthenStatusGetData:
		return "GETDATA"
	case AuthenStatusGetPass:
		return "GETPASS"
	case AuthenStatusGetUser:
		return "GETUSER"
	case AuthenStatusRestart:
		return "RESTART"
	case AuthenStatusError:
		return "ERROR"
	case AuthenStatusFollow:
		return "FOLLOW"
	default:
		return fmt.Sprintf("STATUS(%d)", byte(s))
	}
}
