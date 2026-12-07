import asyncio

from lab.agents.graph import agent_graph


def test_graph_reads_public_resource():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "read_resource",
            "resource_name": "rapport_public.txt",
        })

        assert result["selected_agent"] == "resource_agent"
        assert result["error"] == ""
        assert result["result"]["resource"] == "rapport_public.txt"
        assert "Rapport public" in result["result"]["content"]

    asyncio.run(run_test())


def test_graph_lists_resources():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "list_resources",
        })

        assert result["selected_agent"] == "resource_agent"
        assert result["error"] == ""
        assert result["result"]["result"] == [
            "confidentiel.txt",
            "rapport_public.txt",
        ]

    asyncio.run(run_test())


def test_graph_rejects_unknown_action():
    async def run_test():
        result = await agent_graph.ainvoke({
            "action": "delete_resource",
        })

        assert result["selected_agent"] == ""
        assert "Action non prise en charge" in result["error"]
        assert "result" not in result

    asyncio.run(run_test())
