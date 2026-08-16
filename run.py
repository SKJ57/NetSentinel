import argparse
import uvicorn
import sys
import os
import asyncio

def main():
    parser = argparse.ArgumentParser(description='NetSentinel - AI-Powered NDR Platform')
    parser.add_argument('--pcap', help='PCAP file to replay')
    parser.add_argument('--demo', action='store_true', help='Run in demo mode with sample traffic')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    
    # If --pcap or --demo, trigger pipeline after server starts
    if args.pcap:
        os.environ['STARTUP_PCAP'] = args.pcap
    elif args.demo:
        os.environ['STARTUP_PCAP'] = 'demo/sample_traffic.pcap'
    
    uvicorn.run('backend.main:app', host=args.host, port=args.port, reload=False)

if __name__ == '__main__':
    main()
