"""EviDroid command line for reproducible local analysis."""
import argparse
import json
from pathlib import Path
import engine

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    a = sub.add_parser('analyze'); a.add_argument('apk', type=Path); a.add_argument('--out', type=Path, required=True)
    p = sub.add_parser('prompt'); p.add_argument('case', type=Path); p.add_argument('--out', type=Path, required=True)
    c = sub.add_parser('check'); c.add_argument('case', type=Path); c.add_argument('response', type=Path); c.add_argument('--out', type=Path, required=True); c.add_argument('--normalize-chat-escapes', action='store_true')
    args = parser.parse_args()
    if args.out.exists():
        raise FileExistsError('Choose a new output path to preserve previous evidence.')
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.command == 'analyze':
        result = engine.analyze(args.apk)
        engine.write_json(args.out, result)
    else:
        case = json.loads(args.case.read_text(encoding='utf-8-sig'))
        if args.command == 'prompt':
            args.out.write_text(engine.make_prompt(case), encoding='utf-8')
        else:
            engine.write_json(args.out, engine.check_response(args.response.read_text(encoding='utf-8-sig'), case, args.normalize_chat_escapes))
    print(str(args.out))

if __name__ == '__main__':
    main()
