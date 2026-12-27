# ------------------------------------------------------------------ tail --
# Testing only: point every /root/llmsec path in the written text files at $L.
if [ "$L" != "/root/llmsec" ]; then
  grep -rlI --exclude-dir=__pycache__ '/root/llmsec' "$L" 2>/dev/null | while IFS= read -r f; do
    sed -i "s#/root/llmsec#$L#g" "$f"
  done
fi

echo "$SETUP_VERSION" > "$L/.setup-version"
python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$L/app/data/orders.json"
echo "Ready: the LLM security lab is in $L (setup $SETUP_VERSION)."
